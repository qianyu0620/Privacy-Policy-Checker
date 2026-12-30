/* 隐私合规检测工作台 —— 本地版前端
 *
 * 纯原生 JS，不依赖框架与构建：用户解压即用，不必装 node。
 * 进度落盘在服务端（~/.privacy-compliance/projects），关掉页面/关掉工具都能回来接着做；
 * 浏览器 localStorage 只存模型连接信息，政策原文与结论一律不进浏览器。
 */
(() => {
  "use strict";

  const API = (typeof window !== "undefined" && window.__PC_API_BASE__) || "/api";
  const LS_MODEL = "pc-model-settings"; // 只持久化模型连接与界面选项，不含政策内容
  const LS_DRAFT = "pc-workspace-draft-v1"; // 本地实时草稿（不含 API Key），用于刷新/重开自动恢复
  const LS_DISMISSED_UPDATE = "pc-dismissed-update"; // 记录用户主动忽略的新版本号
  const DRAFT_MAX_POLICY_CHARS = 500000;
  const DRAFT_SAVE_MS = 150;
  const MODEL_SAVE_MS = 200;
  const AUTOSAVE_MS = 800;             // 打字停顿多久落盘服务端项目

  function lsGet(key) {
    try {
      if (typeof localStorage === "undefined" || !localStorage || typeof localStorage.getItem !== "function") return null;
      return localStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }
  function lsSet(key, val) {
    try {
      if (typeof localStorage === "undefined" || !localStorage || typeof localStorage.setItem !== "function") return false;
      localStorage.setItem(key, val);
      return true;
    } catch (e) {
      return false;
    }
  }
  function lsDel(key) {
    try {
      if (typeof localStorage === "undefined" || !localStorage) return;
      if (typeof localStorage.removeItem === "function") localStorage.removeItem(key);
      else if (typeof localStorage.setItem === "function") localStorage.setItem(key, "");
    } catch (e) { /* ignore storage errors */ }
  }

  // 平台 → 展示名/标签样式。新增平台只改这里，避免各处散落 if/else。
// Android / iOS 必须分开列：两端的规则库措辞不同（设备标识用 IDFV/IDFA 还是
// OAID/IMEI，相册替代方案用 PHPicker 还是 MediaStore，短信发送用
// MFMessageComposeViewController 还是 ACTION_SENDTO），混成一项的话
// 报告里会出现「iOS 政策却按安卓标准整改」的问题。
const PLATFORM_META = {
  weixin:   { label: "微信服务号",   short: "服务号",  cls: "ok"   },
  gzghao:   { label: "微信公众号",   short: "公众号",  cls: "ok"   },
  zhifubao: { label: "支付宝生活号", short: "生活号",  cls: "warn" },
  miniapp:  { label: "微信小程序",   short: "小程序",  cls: "ok"   },
  harmony:  { label: "鸿蒙元服务",   short: "鸿蒙",    cls: "ok"   },
  android:  { label: "Android 应用", short: "Android", cls: "warn" },
  ios:      { label: "iOS 应用",     short: "iOS",     cls: "warn" },
  app:      { label: "移动应用（旧）", short: "APP",   cls: "gray" },
};
function platformMeta(id) {
  if (PLATFORM_META[id]) return PLATFORM_META[id];
  const cb = (typeof state !== "undefined" && Array.isArray(state.customBases))
    ? state.customBases.find((b) => b && b.id === id)
    : null;
  if (cb) {
    return { label: cb.name || id, short: cb.shortLabel || (cb.name || id).slice(0, 6), cls: "ok" };
  }
  return { label: id || "未知平台", short: id || "?", cls: "gray" };
}

// 报告 2.1 表「基本信息」的输入框。docx 各平台要的 key 不同，
// 但输入框共用一组：公众号只用前 4 个，App 只用后 5 个，都不用时留空即可。
// 少一项的清空动作就会把「解析安装包自动填好」的值带进下一个项目，所以集中在这张表里。
const INFO_FIELDS = [
  { id: "i_type",         key: "type" },
  { id: "i_account_type", key: "account_type" },
  { id: "i_wechat_id",    key: "wechat_id" },
  { id: "i_cert_subject", key: "cert_subject" },
  { id: "i_package",      key: "package_name" },
  { id: "i_size",         key: "app_size" },
  { id: "i_version",      key: "version" },
  { id: "i_signature",    key: "signature" },
];

function readInfoFields() {
  const out = {};
  for (const f of INFO_FIELDS) out[f.key] = ($(f.id).value || "").trim();
  return out;
}

function writeInfoFields(info) {
  for (const f of INFO_FIELDS) $(f.id).value = info[f.key] || "";
}

const state = {
    providers: {},
    health: null,
    policy: null,        // { text, fileName, fileBase64 }
    result: null,        // analyze 的返回体
    artifact: null,      // Beta 包解析的返回体（政策侧研判拿它做交叉核对）
    overrides: {},       // 编号 → { conclusion, process, advice }
    filter: "nonconform",
    keyword: "",
    onlyEdited: false,
    expanded: {},
    exported: null,
    review: null, // { confirmed: false, generatedAdvice: {} }
    busy: "",
    busyToken: null,
    project: { id: "", name: "" },  // 当前项目（自动保存的目标）
    projects: [],                    // 项目栏列表
    projBatchMode: false,
    projSelected: new Set(),
    projFolderFilter: "__all__",
    projCollapsedDays: new Set(),
    projMoveOpen: false,
    templates: [],
    customBases: [],
    builtinTemplates: [],
    tplActive: null,
    tplDirty: false,
    tplModalOpen: false,
    tplItemEditorOpen: false,
    baseModalOpen: false,
    baseEditingId: "",
    baseSelectTarget: "",
    tplEditingIdx: -1,
    tplIeChecks: [],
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
    ["pending", "待核实"],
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
    try {
      return await res.json();
    } catch (err) {
      throw new Error("服务端返回非 JSON（HTTP " + res.status + "）");
    }
  }

  // timeoutMs 省略 = 不设超时（本地解析都是秒级）。
  // 带 AI 研判的调用要几分钟（几十项逐批走模型），必须给足时间，
  // 但也得有个上限：卡住时让用户看到"超时"而不是永远转圈。
  async function postJson(path, body, timeoutMs) {
    const ctrl = timeoutMs ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    let res;
    try {
      res = await fetch(API + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {}),
        signal: ctrl ? ctrl.signal : undefined,
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new Error("请求超时（已等待 " + Math.round(timeoutMs / 1000) + " 秒）。AI 研判项多时会较慢，可减少检测项或稍后重试。");
      }
      throw err;
    } finally {
      if (timer) clearTimeout(timer);
    }
    let data;
    try { data = await res.json(); }
    catch (err) { throw new Error("服务端返回非 JSON（HTTP " + res.status + "）"); }
    return data;
  }

  async function readResponseStreamOrJson(res, onProgress) {
    const ctype = (
      res && res.headers && typeof res.headers.get === "function"
        ? (res.headers.get("content-type") || "")
        : ""
    ).toLowerCase();
    let finalData = null;
    const handleLine = (raw) => {
      const line = raw.trim();
      if (!line) return;
      let msg;
      try { msg = JSON.parse(line); } catch (err) { return; }
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "progress" && onProgress) onProgress(msg);
      else if (msg.type === "result") finalData = msg.data;
      else if (msg.type === "error") finalData = msg.data || { ok: false, error: msg.error || "请求失败" };
    };
    if (ctype.includes("application/x-ndjson")) {
      if (res.body && typeof res.body.getReader === "function" && typeof TextDecoder === "function") {
        const reader = res.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buf = "";
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const lines = buf.split("\n");
          buf = lines.pop() || "";
          for (const line of lines) handleLine(line);
        }
        buf += decoder.decode();
        if (buf.trim()) handleLine(buf);
        return finalData || { ok: false, error: "流式响应未返回结果" };
      }
      if (typeof res.text === "function") {
        const raw = await res.text();
        for (const line of raw.split("\n")) handleLine(line);
        return finalData || { ok: false, error: "流式响应未返回结果" };
      }
    }
    try {
      return await res.json();
    } catch (parseErr) {
      const e = new Error("non-json");
      e.isNonJson = true;
      e.httpStatus = res ? res.status : 0;
      throw e;
    }
  }

  async function postJsonStream(path, body, { timeoutMs = 900000, onProgress = null, externalCtrl = null } = {}) {
    const ctrl = externalCtrl || (timeoutMs && typeof AbortController === "function" ? new AbortController() : null);
    const timer = (ctrl && timeoutMs) ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    const url = API + path;
    let res;
    try {
      res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/x-ndjson, application/json",
        },
        body: JSON.stringify(body || {}),
        signal: ctrl ? ctrl.signal : undefined,
      });
      return await readResponseStreamOrJson(res, onProgress);
    } catch (err) {
      if (ctrl && ctrl._userCancelled) {
        const cancelErr = new Error("已取消");
        cancelErr.cancelled = true;
        throw cancelErr;
      }
      if (err && err.name === "AbortError") {
        throw new Error("请求超时（已等待 " + Math.round(timeoutMs / 1000) + " 秒）。AI 研判项多时会较慢，可减少检测项或稍后重试。");
      }
      if (err && err.isNonJson) {
        throw new Error("服务端返回非 JSON（HTTP " + (err.httpStatus || (res ? res.status : "?")) + "）");
      }
      throw err;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  function createProgressUi(prefix, ctrl) {
    const wrap = $(prefix + "Prog");
    const txtEl = $(prefix + "ProgText");
    const pctEl = $(prefix + "ProgPct");
    const barEl = $(prefix + "ProgBar");
    const cancelBtn = $("btnCancel" + prefix.charAt(0).toUpperCase() + prefix.slice(1));
    const startedAt = Date.now();
    let curPct = 0;
    let curText = "准备中…";
    const render = () => {
      const secs = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
      if (txtEl) txtEl.textContent = curText;
      if (pctEl) pctEl.textContent = Math.round(curPct) + "%" + (secs > 0 ? " · " + secs + "s" : "");
      if (barEl) barEl.style.width = Math.max(0, Math.min(100, curPct)) + "%";
    };
    if (wrap && wrap.classList) wrap.classList.remove("hidden");
    render();
    const tick = typeof setInterval === "function" ? setInterval(render, 1000) : null;
    if (cancelBtn) {
      cancelBtn.disabled = false;
      cancelBtn.onclick = () => {
        cancelBtn.disabled = true;
        curText = "正在取消…";
        render();
        if (ctrl) {
          ctrl._userCancelled = true;
          try { ctrl.abort(); } catch (err) {}
        }
      };
    }
    return {
      update(pct, text) {
        if (typeof pct === "number" && Number.isFinite(pct)) {
          curPct = Math.max(curPct, Math.min(99, pct));
        }
        if (text) curText = String(text);
        render();
      },
      finish() {
        if (tick !== null && typeof clearInterval === "function") clearInterval(tick);
        if (cancelBtn) cancelBtn.onclick = null;
        if (wrap && wrap.classList) wrap.classList.add("hidden");
        if (barEl) barEl.style.width = "0%";
      },
    };
  }

  // 安装包走原始字节流：帧格式 = 4 字节大端选项长度 + 选项 JSON + 文件字节。
  // 不用 base64 的原因：169MB 的银行 APK base64 后 226MB，readAsDataURL + JSON.stringify
  // 会在渲染进程里先放两份字符串，再撞上服务端请求体上限；Blob 让浏览器直接从磁盘流式读取，
  // 服务端也只是管道转发，全程不占内存、不落盘。
  async function postArtifactStream(fileOrFiles, options, timeoutMs, streamOpts = {}) {
    const files = Array.isArray(fileOrFiles) ? fileOrFiles : [fileOrFiles];
    const optBytes = new TextEncoder().encode(JSON.stringify(options || {}));
    const head = new Uint8Array(4);
    new DataView(head.buffer).setUint32(0, optBytes.length, false);
    const body = new Blob([head, optBytes, ...files], { type: "application/octet-stream" });
    const firstName = (files[0] && files[0].name) || (options && options.name) || "artifact";
    const ctrl = streamOpts.externalCtrl || (timeoutMs && typeof AbortController === "function" ? new AbortController() : null);
    const timer = (ctrl && timeoutMs) ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    const onProgress = streamOpts.onProgress || null;
    let res;
    try {
      res = await fetch(API + "/artifact/parse-stream?name=" + encodeURIComponent(firstName), {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "Accept": "application/x-ndjson, application/json",
        },
        body,
        signal: ctrl ? ctrl.signal : undefined,
      });
      return await readResponseStreamOrJson(res, onProgress);
    } catch (err) {
      if (ctrl && ctrl._userCancelled) {
        const cancelErr = new Error("已取消");
        cancelErr.cancelled = true;
        throw cancelErr;
      }
      if (err && err.name === "AbortError") {
        throw new Error("解析超时（已等待 " + Math.round(timeoutMs / 1000) + " 秒）。大包解压与 AI 研判都较慢，可稍后重试。");
      }
      if (err && err.isNonJson) {
        const st = err.httpStatus || (res ? res.status : "?");
        const hint = st === 413
          ? "安装包超过服务端上限，已拒绝解析。"
          : st === 400
            ? "上传不完整或请求格式不对，请重新选择安装包再解析。"
            : "服务端返回了无法识别的内容。";
        throw new Error(hint + "（HTTP " + st + "）");
      }
      throw new Error("上传失败：" + (err && err.message ? err.message : "网络错误") +
        "。请确认 DSH 面板服务在线后重试。");
    } finally {
      if (timer) clearTimeout(timer);
    }
  }


  /* ── 项目栏 + 自动保存 ─────────────────────────────── */

  let saveState = "idle";   // idle | saving | saved | error
  let draftTimer = null;
  let modelSaveTimer = null;

  function setSaveFlag(txt, cls) {
    const n = $("saveFlag");
    if (!n) return;
    n.textContent = txt || "";
    n.className = "saveflag" + (cls ? " " + cls : "");
  }

  function currentTemplateId() {
    const n = $("templateId");
    return n ? String(n.value || "").trim() : "";
  }

  function currentFormState() {
    return {
      name: $("projectName").value.trim(),
      productName: $("productName").value.trim(),
      platform: $("platform").value,
      templateId: currentTemplateId(),
      standard: $("standard").value,
      policyText: $("policyText").value || (state.policy && state.policy.text) || "",
      policyName: (state.policy && state.policy.fileName) || "",
      policySummary: (state.result && state.result.policy) || null,
      policyHyperlinks: (state.policy && state.policy.hyperlinks) || [],
      stats: state.result ? counts() : null,
      overrides: state.overrides,
      replaceOverrides: true,
      info: readInfoFields(),
      serviceType: $("i_svc").value,
      sdkUrl: ($("i_sdk_url") && $("i_sdk_url").value.trim()) || "",
      sdkText: $("i_sdk").value,
      betaWxid: ($("betaWxid") && $("betaWxid").value.trim()) || "",
    };
  }

  function hasAnyDraftContent(d) {
    if (!d || typeof d !== "object") return false;
    if (d.projectId || d.name || d.productName || d.policyText || d.policyName || d.sdkUrl || d.sdkText || d.betaWxid || d.templateId) return true;
    if (d.platform && d.platform !== "weixin") return true;
    if (d.standard && d.standard !== "strict") return true;
    if (d.serviceType && d.serviceType !== "auto") return true;
    const info = d.info && typeof d.info === "object" ? d.info : {};
    return Object.values(info).some((v) => String(v || "").trim().length > 0);
  }

  function buildLocalDraft() {
    const policyText = $("policyText").value || (state.policy && state.policy.text) || "";
    const omitted = policyText.length > DRAFT_MAX_POLICY_CHARS;
    return {
      v: 1,
      savedAt: Date.now(),
      projectId: (state.project && state.project.id) || "",
      name: $("projectName").value,
      productName: $("productName").value,
      platform: $("platform").value || "weixin",
      templateId: currentTemplateId(),
      standard: $("standard").value || "strict",
      info: readInfoFields(),
      serviceType: $("i_svc").value || "auto",
      sdkUrl: ($("i_sdk_url") && $("i_sdk_url").value) || "",
      sdkText: $("i_sdk").value || "",
      betaWxid: ($("betaWxid") && $("betaWxid").value) || "",
      policyName: (state.policy && state.policy.fileName) || "",
      policyText: omitted ? "" : policyText,
      policyOmitted: omitted,
    };
  }

  function cancelPendingDraft() {
    if (draftTimer) {
      clearTimeout(draftTimer);
      draftTimer = null;
    }
  }

  function clearLocalDraft() {
    cancelPendingDraft();
    lsDel(LS_DRAFT);
  }

  function saveLocalDraft(opts = {}) {
    cancelPendingDraft();
    const draft = buildLocalDraft();
    if (!hasAnyDraftContent(draft)) {
      lsDel(LS_DRAFT);
      return;
    }
    let ok = false;
    try {
      ok = lsSet(LS_DRAFT, JSON.stringify(draft));
    } catch (e) { ok = false; }
    if (!ok && draft.policyText) {
      draft.policyText = "";
      draft.policyOmitted = true;
      try { ok = lsSet(LS_DRAFT, JSON.stringify(draft)); } catch (e) { ok = false; }
    }
    if (ok && !opts.quiet && saveState !== "saving" && !state.saveTimer) {
      setSaveFlag("本地已保存 " + new Date().toLocaleTimeString(), "ok");
    }
  }

  function scheduleLocalDraft() {
    cancelPendingDraft();
    draftTimer = setTimeout(() => {
      draftTimer = null;
      saveLocalDraft({ quiet: false });
    }, DRAFT_SAVE_MS);
  }

  let lastUpdateInfo = null;

  function renderUpdateUi(info, opts = {}) {
    const manual = Boolean(opts.manual);
    const pill = $("updatePill");
    const banner = $("updateBanner");
    const title = $("updateTitle");
    const sub = $("updateSub");
    const notes = $("updateNotes");
    const link = $("updateLink");
    lastUpdateInfo = info || null;
    if (!info || !info.hasUpdate || !info.latestVersion) {
      if (pill && pill.classList && typeof pill.classList.add === "function") pill.classList.add("hidden");
      if (banner && banner.classList && typeof banner.classList.add === "function") banner.classList.add("hidden");
      if (manual) {
        if (info && info.checked) {
          toast("当前已是最新版本 v" + (info.currentVersion || ""));
        } else {
          toast("检查更新失败：" + ((info && info.error) || "网络不可用"), true);
        }
      }
      return;
    }
    const latest = String(info.latestVersion).replace(/^[vV]/, "");
    const cur = String(info.currentVersion || "").replace(/^[vV]/, "");
    if (pill) {
      pill.textContent = "新版本 v" + latest;
      if (typeof pill.setAttribute === "function") {
        pill.setAttribute("title", "发现新版本 v" + latest + "（当前 v" + cur + "），点击查看");
      }
      if (pill.classList && typeof pill.classList.remove === "function") pill.classList.remove("hidden");
    }
    if (title) title.textContent = "发现新版本 v" + latest;
    if (sub) sub.textContent = cur ? ("当前版本 v" + cur) : "";
    if (notes) {
      const nTxt = String(info.releaseNotes || "").trim();
      notes.textContent = nTxt;
      if (notes.classList && typeof notes.classList.toggle === "function") {
        notes.classList.toggle("hidden", !nTxt);
      }
    }
    if (link && info.releaseUrl) {
      link.href = info.releaseUrl;
    }
    const dismissed = lsGet(LS_DISMISSED_UPDATE) || "";
    const shouldShowBanner = manual || dismissed !== latest;
    if (banner && banner.classList && typeof banner.classList.toggle === "function") {
      banner.classList.toggle("hidden", !shouldShowBanner);
    }
    if (manual) {
      toast("发现新版本 v" + latest + "（当前 v" + cur + "）");
    }
  }

  async function checkForUpdate(force = false) {
    const btn = $("btnCheckUpdate");
    if (force && btn) {
      btn.disabled = true;
      btn.textContent = "检查中…";
    }
    try {
      const res = await getJson("/check-update" + (force ? "?force=1" : ""));
      renderUpdateUi(res, { manual: force });
    } catch (err) {
      if (force) toast("检查更新失败：" + ((err && err.message) || "网络错误"), true);
    } finally {
      if (force && btn) {
        btn.disabled = false;
        btn.textContent = "检查更新";
      }
    }
  }

  function applyDraftFields(d, opts = {}) {
    if (!d || typeof d !== "object") return;
    if ($("projectName")) $("projectName").value = d.name || "";
    if ($("productName")) $("productName").value = d.productName || "";
    if ($("platform") && d.platform) $("platform").value = normalizePlatformUi(d.platform);
    if ($("templateId") && d.templateId !== undefined) {
      const tid = String(d.templateId || "").trim();
      const sel = $("templateId");
      if (!tid || !sel.options || !sel.options.length || Array.from(sel.options).some((o) => o.value === tid)) {
        sel.value = tid;
      }
    }
    if ($("standard") && d.standard) $("standard").value = d.standard === "lenient" ? "lenient" : "strict";
    if (d.info && typeof d.info === "object") writeInfoFields(d.info);
    if ($("i_svc") && d.serviceType) $("i_svc").value = d.serviceType;
    if ($("i_sdk_url")) $("i_sdk_url").value = d.sdkUrl || "";
    if ($("i_sdk")) $("i_sdk").value = d.sdkText || "";
    if ($("betaWxid")) $("betaWxid").value = d.betaWxid || "";
    if (!(opts.preserveExistingPolicy && d.policyOmitted)) {
      if ($("policyText")) $("policyText").value = d.policyText || "";
      if ($("fileName")) $("fileName").textContent = d.policyName ? d.policyName + "（已恢复）" : "";
      if (d.policyName) {
        state.policy = { fileName: d.policyName, fileBase64: "", text: d.policyText || "", hyperlinks: [] };
      } else if (d.policyText) {
        state.policy = null;
      }
    }
    updatePolicyMeta();
  }

  async function restoreLocalDraft() {
    const raw = lsGet(LS_DRAFT);
    if (!raw) return;
    let draft = null;
    try { draft = JSON.parse(raw); } catch (e) { return; }
    if (!draft || typeof draft !== "object" || !hasAnyDraftContent(draft)) return;
    const gen = viewGeneration;
    if (draft.projectId) {
      try {
        const r = await getJson("/projects?id=" + encodeURIComponent(draft.projectId));
        if (gen !== viewGeneration) return;
        if (r && r.ok && r.project) {
          applyProject(r.project, { silent: true });
          if (Number(draft.savedAt || 0) > Number(r.project.updatedAt || 0)) {
            applyDraftFields(draft, { preserveExistingPolicy: Boolean(draft.policyOmitted) });
            saveLocalDraft({ quiet: true });
          }
          setSaveFlag("已恢复上次项目", "ok");
          toast("已自动恢复上次未完成的进度与选项");
          return;
        }
      } catch (e) { /* 服务端项目不可用时回退到本地草稿 */ }
    }
    if (gen !== viewGeneration) return;
    applyDraftFields(draft);
    if ($("policyText") && $("policyText").value.trim()) {
      $("analyzeNote").textContent = "已自动恢复上次输入内容，可直接继续编辑或点「开始检测」";
    }
    setSaveFlag("已恢复本地草稿", "ok");
    toast("已自动恢复上次未完成的输入与选项");
  }

  function allocProjectId() {
    let id = "";
    for (let i = 0; i < 12; i += 1) id += Math.floor(Math.random() * 16).toString(16);
    return id;
  }

  /** 立刻落盘（autosave 的最终动作）。force=false 时内容没变就跳过。 */
  async function flushSave(reason) {
    const form = currentFormState();
    const hasThing = form.policyText || form.policyName || state.result;
    if (!hasThing) {
      saveLocalDraft({ quiet: false });
      return;
    }
    // 还没 id 且有实质内容 → 客户端预分配 12 位 hex id，避免并发保存建出重复孤儿项目
    if (!state.project.id) state.project.id = allocProjectId();
    const payload = Object.assign({}, form, { id: state.project.id });
    if (state.exported) payload.exported = true;
    if (state.result && state.result.ai) payload.aiUsed = !!(state.result.ai || {}).used;
    const seq = ++state.saveSeq;
    saveState = "saving";
    setSaveFlag("保存中…", "busy");
    try {
      const res = await postJson("/projects/save", payload);
      if (seq !== state.saveSeq) return;    // 有更新的保存请求在路上，忽略本次回执
      if (!res.ok) throw new Error(res.error || "保存失败");
      state.project.id = res.id;
      if (!state.project.name && form.name) state.project.name = form.name;
      const t = new Date();
      saveState = "saved";
      setSaveFlag("已保存 " + t.toLocaleTimeString(), "ok");
      saveLocalDraft({ quiet: true });
    } catch (err) {
      if (seq !== state.saveSeq) return;
      saveState = "error";
      saveLocalDraft({ quiet: true });
      setSaveFlag("保存失败：" + err.message, "bad");
    }
  }

  function cancelPendingSave() {
    if (state.saveTimer) {
      clearTimeout(state.saveTimer);
      state.saveTimer = null;
    }
  }

  async function flushPendingSave(reason) {
    if (state.saveTimer) {
      cancelPendingSave();
      await flushSave(reason);
    }
  }

  /** 防抖：输入后立即防抖写本地草稿，并按 AUTOSAVE_MS 同步服务端项目。 */
  function scheduleSave(reason) {
    if (["file", "form", "sdk"].includes(reason)) invalidateReview();
    scheduleLocalDraft();
    cancelPendingSave();
    setSaveFlag("待保存…", "busy");
    state.saveTimer = setTimeout(() => {
      state.saveTimer = null;
      flushSave(reason);
    }, AUTOSAVE_MS);
  }

  /** 页面要关/切走时强制落盘（本地草稿与模型选项同步落盘，服务端用 sendBeacon）。 */
  function flushOnUnload() {
    if (modelSaveTimer) {
      clearTimeout(modelSaveTimer);
      modelSaveTimer = null;
    }
    if (state.providers && Object.keys(state.providers).length) {
      saveModelSettings();
    }
    saveLocalDraft({ quiet: true });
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

  function abortActiveRequest() {
    if (state.activeCtrl) {
      state.activeCtrl._userCancelled = true;
      try { state.activeCtrl.abort(); } catch (err) {}
      state.activeCtrl = null;
    }
  }

  function resetBusyState() {
    state.busy = "";
    state.busyToken = null;
    if ($("btnAnalyze")) $("btnAnalyze").disabled = false;
    if ($("btnBetaParse")) $("btnBetaParse").disabled = false;
    if ($("btnExport")) $("btnExport").disabled = false;
  }

  function catalogGroup(p) {
    const v = String(p || "").trim().toLowerCase();
    return (v === "app" || v === "android") ? "app" : v;
  }

  function normalizePlatformUi(p) {
    let v = String(p || "").trim() || "weixin";
    if (v === "app") v = "android";
    if (v.startsWith("base_") && (state.customBases || []).some((b) => b && b.id === v)) {
      return v;
    }
    const sel = $("platform");
    if (sel && sel.options && sel.options.length) {
      const exists = Array.from(sel.options).some((o) => o.value === v);
      if (!exists) v = "weixin";
    }
    return v;
  }

  let viewGeneration = 0, reviewRevision = 0, overridePlatform = "", overrideTemplateId = "";
  function applyProject(p, opts = {}) {
    abortActiveRequest();
    resetBusyState();
    cancelPendingSave();
    const uiPlat = normalizePlatformUi(p.platform);
    const savedTpl = String(p.templateId || "").trim();
    ++viewGeneration; ++state.saveSeq; invalidateReview(); overridePlatform = uiPlat; overrideTemplateId = savedTpl;
    state.project = { id: p.id, name: p.name || "" };
    $("projectName").value = p.name || "";
    $("productName").value = p.productName || "";
    $("platform").value = uiPlat;
    if ($("templateId")) {
      const tSel = $("templateId");
      const hasTpl = !savedTpl || !tSel.options || !tSel.options.length || Array.from(tSel.options).some((o) => o.value === savedTpl);
      if (hasTpl) {
        tSel.value = savedTpl;
      } else {
        tSel.value = "";
        overrideTemplateId = "";
        toast("该项目关联的自定义模板已不存在，已回退到内置标准模板", true);
      }
    }
    // 正式报告口径是严格档；已保存项目若有明确口径则原样恢复
    $("standard").value = p.standard || "strict";
    $("policyText").value = p.policyText || "";
    writeInfoFields(p.info || {});
    $("i_svc").value = p.serviceType || "auto";
    if ($("i_sdk_url")) $("i_sdk_url").value = p.sdkUrl || "";
    $("i_sdk").value = p.sdkText || "";
    if ($("betaWxid")) $("betaWxid").value = p.betaWxid || "";
    state.overrides = p.overrides || {};
    state.exported = null;
    state.result = null;
    state.expanded = {};
    // 装包事实不随存档保存（解析承诺不落盘）：换项目必须清掉，否则上一个项目的
    // 包证据会被当成当前项目的交叉核对依据，而界面上看不出任何异常。
    resetArtifactUi("本项目未关联安装包：需要「政策 × 包内事实」交叉核对时，请重新解析安装包");
    $("cardResult").classList.add("hidden");
    $("cardExport").classList.add("hidden");
    $("fileName").textContent = p.policyName ? p.policyName + "（已存档）" : "";
    state.policy = (p.policyName || (p.policyHyperlinks && p.policyHyperlinks.length))
      ? { fileName: p.policyName || "", fileBase64: "", text: p.policyText || "", hyperlinks: p.policyHyperlinks || [] }
      : null;
    if (typeof renderLinks === "function") renderLinks(null);
    if (p.policyText) {
      $("analyzeNote").textContent = "已恢复存档，点「开始检测」重新研判";
    }
    setSaveFlag("已载入项目", "ok");
    updatePolicyMeta();
    saveLocalDraft({ quiet: true });
    if (!opts.silent) {
      closeDrawer();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }

  function newProject(opts = {}) {
    abortActiveRequest();
    resetBusyState();
    cancelPendingSave();
    clearLocalDraft();
    ++viewGeneration; ++state.saveSeq; invalidateReview(); overridePlatform = ""; overrideTemplateId = "";
    state.project = { id: "", name: "" };
    state.result = null;
    state.overrides = {};
    state.exported = null;
    state.expanded = {};
    state.policy = null;
    ["projectName", "productName", "policyText", "i_sdk", "i_sdk_url", "betaWxid"]
      .concat(INFO_FIELDS.map((f) => f.id))
      .forEach((id) => { if ($(id)) $(id).value = ""; });
    $("fileName").textContent = "";
    if ($("platform")) $("platform").value = "weixin";
    if ($("templateId")) $("templateId").value = "";
    $("standard").value = "strict";
    resetArtifactUi("");
    $("i_svc").value = "auto";
    $("cardResult").classList.add("hidden");
    $("cardExport").classList.add("hidden");
    if (typeof renderLinks === "function") renderLinks(null);
    updatePolicyMeta();
    setSaveFlag("");
    if (!opts.keepDrawer) closeDrawer();
    if (!opts.silent) toast("已新建项目");
  }

  function fmtTime(ms) {
    if (!ms) return "";
    const d = new Date(ms);
    const p = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) +
      " " + p(d.getHours()) + ":" + p(d.getMinutes());
  }

  const PROJ_PRESET_FOLDERS = ["待复核", "已归档"];
  const DATE_KEY_RE = /^\d{4}-\d{2}-\d{2}$/;
  const WEEK_NAMES = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];

  function localDateKey(ms) {
    if (!ms) return "";
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return "";
    const p = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
  }

  function todayDateKey() {
    return localDateKey(Date.now());
  }

  function shiftDateKey(dayKey, deltaDays) {
    if (!DATE_KEY_RE.test(dayKey)) return "";
    const [y, m, d] = dayKey.split("-").map(Number);
    const dt = new Date(y, m - 1, d + deltaDays);
    return localDateKey(dt.getTime());
  }

  function projectDayKey(p) {
    const custom = typeof (p && p.groupDate) === "string" ? p.groupDate.trim() : "";
    if (DATE_KEY_RE.test(custom)) return custom;
    return localDateKey((p && (p.updatedAt || p.createdAt)) || 0) || "未知日期";
  }

  function formatDayGroupTitle(dayKey) {
    if (dayKey === "未知日期" || !DATE_KEY_RE.test(dayKey)) return "未知日期";
    const today = todayDateKey();
    if (dayKey === today) return "今天 · " + dayKey;
    if (dayKey === shiftDateKey(today, -1)) return "昨天 · " + dayKey;
    const [y, m, d] = dayKey.split("-").map(Number);
    const dt = new Date(y, m - 1, d);
    return dayKey + " · " + WEEK_NAMES[dt.getDay()];
  }

  function filteredProjects() {
    const f = state.projFolderFilter || "__all__";
    if (f === "__all__") return state.projects;
    if (f === "__none__") return state.projects.filter((p) => !(p.folder || "").trim());
    return state.projects.filter((p) => (p.folder || "").trim() === f);
  }

  function collectProjectFolders() {
    const counts = new Map();
    let noneCount = 0;
    state.projects.forEach((p) => {
      const f = (p.folder || "").trim();
      if (!f) {
        noneCount += 1;
      } else {
        counts.set(f, (counts.get(f) || 0) + 1);
      }
    });
    return { counts, noneCount };
  }

  function resetMovePanelState() {
    state.projMoveOpen = false;
    const panel = $("pmovePanel");
    if (panel) panel.classList.add("hidden");
    const dateInp = $("pmoveDate");
    if (dateInp) {
      dateInp.value = "";
      if (dateInp.dataset) delete dateInp.dataset.resetAuto;
    }
    const sel = $("pmoveFolderSel");
    if (sel) sel.value = "__keep__";
    const custom = $("pmoveFolderCustom");
    if (custom) {
      custom.value = "";
      custom.classList.add("hidden");
    }
    const hint = $("pmoveHint");
    if (hint) hint.textContent = "可只改日期、只改分组或同时移动";
  }

  function populateMoveFolderSelect() {
    const sel = $("pmoveFolderSel");
    if (!sel) return;
    const { counts } = collectProjectFolders();
    const names = [];
    PROJ_PRESET_FOLDERS.forEach((n) => { if (!names.includes(n)) names.push(n); });
    Array.from(counts.keys()).sort((a, b) => a.localeCompare(b, "zh-CN")).forEach((n) => {
      if (!names.includes(n)) names.push(n);
    });
    sel.innerHTML = "";
    const addOpt = (val, label) => {
      const opt = el("option", "", label);
      opt.value = val;
      sel.appendChild(opt);
    };
    addOpt("__keep__", "不改变分组");
    addOpt("__clear__", "未分组（清除分组）");
    names.forEach((n) => addOpt("folder:" + n, n));
    addOpt("__new__", "+ 新建分组…");
    sel.value = "__keep__";
    const custom = $("pmoveFolderCustom");
    if (custom) {
      custom.value = "";
      custom.classList.add("hidden");
    }
  }

  function toggleProjSelected(pid, force) {
    if (!pid) return;
    const want = force === undefined ? !state.projSelected.has(pid) : Boolean(force);
    if (want) state.projSelected.add(pid);
    else state.projSelected.delete(pid);
  }

  function setBatchMode(on) {
    state.projBatchMode = Boolean(on);
    if (!state.projBatchMode) {
      state.projSelected.clear();
      resetMovePanelState();
    }
    renderProjectList();
  }

  function renderFolderBar() {
    const bar = $("pfolderBar");
    if (!bar) return;
    const { counts, noneCount } = collectProjectFolders();
    if (counts.size === 0) {
      state.projFolderFilter = "__all__";
      bar.innerHTML = "";
      bar.classList.add("hidden");
      return;
    }
    if (
      state.projFolderFilter !== "__all__" &&
      state.projFolderFilter !== "__none__" &&
      !counts.has(state.projFolderFilter)
    ) {
      state.projFolderFilter = "__all__";
    }
    bar.innerHTML = "";
    bar.classList.remove("hidden");
    const addChip = (key, label) => {
      const btn = el("button", "pfolder-chip" + (state.projFolderFilter === key ? " on" : ""), label);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", state.projFolderFilter === key ? "true" : "false");
      btn.onclick = () => {
        state.projFolderFilter = key;
        renderFolderBar();
        renderProjectList();
      };
      bar.appendChild(btn);
    };
    addChip("__all__", "全部 " + state.projects.length);
    if (noneCount > 0) addChip("__none__", "未分组 " + noneCount);
    Array.from(counts.keys()).sort((a, b) => a.localeCompare(b, "zh-CN")).forEach((name) => {
      addChip(name, name + " " + counts.get(name));
    });
  }

  function syncBatchUi(visibleItems) {
    const drawer = $("drawer");
    if (drawer && drawer.classList) {
      drawer.classList.toggle("batch-mode", state.projBatchMode);
    }
    const btnMode = $("btnBatchMode");
    if (btnMode) {
      btnMode.textContent = state.projBatchMode ? "完成" : "多选";
      if (btnMode.classList) {
        btnMode.classList.toggle("primary", state.projBatchMode);
        btnMode.classList.toggle("subtle", !state.projBatchMode);
      }
    }
    const bar = $("pbatchBar");
    if (bar && bar.classList) {
      bar.classList.toggle("hidden", !state.projBatchMode);
    }
    const visible = visibleItems || filteredProjects();
    const visibleIds = new Set(visible.map((p) => p.id));
    let selectedVisible = 0;
    visibleIds.forEach((id) => { if (state.projSelected.has(id)) selectedVisible += 1; });
    const totalSel = state.projSelected.size;
    const cnt = $("pbatchCount");
    if (cnt) cnt.textContent = "已选 " + totalSel + " 项";
    const chkAll = $("chkSelectAllProj");
    if (chkAll) {
      chkAll.checked = visible.length > 0 && selectedVisible === visible.length;
      chkAll.indeterminate = selectedVisible > 0 && selectedVisible < visible.length;
    }
    const btnMove = $("btnBatchMoveToggle");
    if (btnMove) btnMove.disabled = totalSel === 0;
    const btnDel = $("btnBatchDelete");
    if (btnDel) {
      btnDel.disabled = totalSel === 0;
      btnDel.textContent = totalSel > 0 ? ("批量删除 (" + totalSel + ")") : "批量删除";
    }
    const panel = $("pmovePanel");
    if (panel && panel.classList) {
      panel.classList.toggle("hidden", !(state.projBatchMode && state.projMoveOpen && totalSel > 0));
    }
  }

  async function openDrawer() {
    await flushPendingSave("drawer");
    $("drawer").classList.remove("hidden");
    $("mask").classList.remove("hidden");
    await loadProjects();
  }

  function closeDrawer() {
    state.projBatchMode = false;
    state.projSelected.clear();
    resetMovePanelState();
    const drawer = $("drawer");
    if (drawer) {
      drawer.classList.remove("batch-mode");
      drawer.classList.add("hidden");
    }
    $("mask").classList.add("hidden");
    const btnMode = $("btnBatchMode");
    if (btnMode) {
      btnMode.textContent = "多选";
      if (btnMode.classList) {
        btnMode.classList.remove("primary");
        btnMode.classList.add("subtle");
      }
    }
    const bar = $("pbatchBar");
    if (bar && bar.classList) bar.classList.add("hidden");
  }

  async function loadProjects() {
    const box = $("plist");
    box.innerHTML = "";
    box.appendChild(el("p", "mini", "读取中…"));
    try {
      const res = await getJson("/projects");
      state.projects = res.projects || [];
      const liveIds = new Set(state.projects.map((p) => p.id));
      Array.from(state.projSelected).forEach((id) => {
        if (!liveIds.has(id)) state.projSelected.delete(id);
      });
      $("projectDir").textContent = res.dir || "";
      renderFolderBar();
      renderProjectList();
    } catch (err) {
      box.innerHTML = "";
      box.appendChild(el("p", "mini bad", "读取项目失败：" + err.message));
      syncBatchUi([]);
    }
  }

  function renderProjectList() {
    const box = $("plist");
    if (!box) return;
    const badge = $("projTotalBadge");
    if (badge) {
      badge.textContent = String(state.projects.length);
      if (badge.classList) badge.classList.toggle("hidden", state.projects.length === 0);
    }
    box.innerHTML = "";
    if (!state.projects.length) {
      box.appendChild(el("p", "mini", "还没有项目。填好政策开始检测，进度会自动存到这里。"));
      syncBatchUi([]);
      return;
    }
    const visible = filteredProjects();
    if (!visible.length) {
      box.appendChild(el("p", "mini", "当前分组下没有项目。"));
      syncBatchUi(visible);
      return;
    }

    const groups = new Map();
    visible.forEach((p) => {
      const key = projectDayKey(p);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(p);
    });
    const keys = Array.from(groups.keys()).sort((a, b) => {
      if (a === "未知日期" && b !== "未知日期") return 1;
      if (b === "未知日期" && a !== "未知日期") return -1;
      return a < b ? 1 : a > b ? -1 : 0;
    });

    keys.forEach((dayKey) => {
      const items = groups.get(dayKey).slice().sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
      const collapsed = state.projCollapsedDays.has(dayKey);
      const sec = el("section", "pday" + (collapsed ? " collapsed" : ""));
      sec.setAttribute("data-day", dayKey);

      const hd = el("div", "pday-hd");
      const dayChk = el("input", "pday-chk");
      dayChk.type = "checkbox";
      dayChk.setAttribute("aria-label", "全选 " + dayKey + " 的项目");
      const daySelCount = items.filter((p) => state.projSelected.has(p.id)).length;
      dayChk.checked = items.length > 0 && daySelCount === items.length;
      dayChk.indeterminate = daySelCount > 0 && daySelCount < items.length;
      dayChk.onclick = (e) => e.stopPropagation();
      dayChk.onchange = () => {
        const want = Boolean(dayChk.checked);
        items.forEach((p) => toggleProjSelected(p.id, want));
        renderProjectList();
      };
      hd.appendChild(dayChk);

      const toggle = el("button", "pday-toggle");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
      const chev = el("span", "pday-chev", "▾");
      chev.setAttribute("aria-hidden", "true");
      toggle.appendChild(chev);
      toggle.appendChild(el("span", "pday-title", formatDayGroupTitle(dayKey)));
      toggle.appendChild(el("span", "pday-cnt", String(items.length)));
      toggle.onclick = () => {
        if (state.projCollapsedDays.has(dayKey)) state.projCollapsedDays.delete(dayKey);
        else state.projCollapsedDays.add(dayKey);
        renderProjectList();
      };
      hd.appendChild(toggle);
      sec.appendChild(hd);

      const body = el("div", "pday-body");
      items.forEach((p) => body.appendChild(renderProjectRow(p)));
      sec.appendChild(body);
      box.appendChild(sec);
    });

    syncBatchUi(visible);
  }

  function renderProjectRow(p) {
    const isSel = state.projSelected.has(p.id);
    const row = el("div", "prow" + (p.id === state.project.id ? " on" : "") + (isSel ? " sel" : ""));
    row.setAttribute("data-id", p.id);
    const top = el("div", "prow-top");
    const chk = el("input", "prow-chk");
    chk.type = "checkbox";
    chk.checked = isSel;
    chk.setAttribute("aria-label", "选择项目 " + (p.name || p.productName || p.id));
    chk.onclick = (e) => e.stopPropagation();
    chk.onchange = () => {
      toggleProjSelected(p.id, chk.checked);
      renderProjectList();
    };
    top.appendChild(chk);
    top.appendChild(el("span", "prow-name", p.name || p.productName || "未命名项目"));

    const tags = el("div", "prow-tags");
    tags.appendChild(el("span", "tag " + platformMeta(p.platform).cls,
      platformMeta(p.platform).short));
    if (p.standard === "lenient") tags.appendChild(el("span", "tag gray", "宽松"));
    if ((p.folder || "").trim()) tags.appendChild(el("span", "tag folder", p.folder.trim()));
    const origDate = localDateKey(p.updatedAt || p.createdAt);
    if (p.groupDate && DATE_KEY_RE.test(p.groupDate) && origDate && p.groupDate !== origDate) {
      tags.appendChild(el("span", "tag moved-date", "已移期"));
    }
    top.appendChild(tags);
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
        await flushPendingSave("switch-project");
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
        const res = await postJson("/projects/delete", { id: p.id });
        if (res && res.ok === false) throw new Error(res.error || "删除失败");
        state.projSelected.delete(p.id);
        if (state.project.id === p.id) {
          newProject({ silent: true, keepDrawer: true });
          toast("已删除当前项目");
        }
        await loadProjects();
      } catch (err) { toast("删除失败：" + err.message, true); }
    };
    bot.appendChild(open);
    bot.appendChild(del);
    row.appendChild(bot);
    row.onclick = () => {
      if (state.projBatchMode) {
        toggleProjSelected(p.id);
        renderProjectList();
        return;
      }
      open.onclick(new Event("click"));
    };
    return row;
  }

  async function doBatchDeleteProjects() {
    const ids = Array.from(state.projSelected);
    if (!ids.length) return;
    if (!confirm("确认删除选中的 " + ids.length + " 个项目？该操作不可恢复。")) return;
    try {
      const res = await postJson("/projects/batch-delete", { ids });
      if (!res || res.ok === false) throw new Error((res && res.error) || "批量删除失败");
      const deleted = Array.isArray(res.deleted) ? res.deleted : [];
      if (state.project.id && deleted.includes(state.project.id)) {
        newProject({ silent: true, keepDrawer: true });
      }
      state.projSelected.clear();
      resetMovePanelState();
      await loadProjects();
      const extra = (res.failed && res.failed.length) ? ("（" + res.failed.length + " 项失败）") : "";
      toast("已删除 " + deleted.length + " 个项目" + extra);
    } catch (err) {
      toast("批量删除失败：" + err.message, true);
    }
  }

  async function doConfirmBatchMove() {
    const ids = Array.from(state.projSelected);
    if (!ids.length) return;
    const payload = { ids };
    const dateInp = $("pmoveDate");
    const resetAuto = Boolean(dateInp && dateInp.dataset && dateInp.dataset.resetAuto === "1");
    const pickedDate = dateInp ? (dateInp.value || "").trim() : "";
    if (resetAuto) {
      payload.groupDate = "";
    } else if (pickedDate) {
      payload.groupDate = pickedDate;
    }

    const sel = $("pmoveFolderSel");
    const selVal = sel ? sel.value : "__keep__";
    if (selVal === "__clear__") {
      payload.folder = "";
    } else if (selVal === "__new__") {
      const customName = $("pmoveFolderCustom") ? ($("pmoveFolderCustom").value || "").trim() : "";
      if (!customName) {
        toast("请输入新分组名称", true);
        if ($("pmoveFolderCustom")) $("pmoveFolderCustom").focus();
        return;
      }
      payload.folder = customName;
    } else if (selVal && selVal.startsWith("folder:")) {
      payload.folder = selVal.slice("folder:".length);
    }

    if (!("groupDate" in payload) && !("folder" in payload)) {
      toast("请选择目标日期或目标分组", true);
      return;
    }

    try {
      const res = await postJson("/projects/batch-move", payload);
      if (!res || res.ok === false) throw new Error((res && res.error) || "移动失败");
      const movedCount = typeof res.count === "number" ? res.count : (res.moved || []).length;
      if (payload.groupDate) state.projCollapsedDays.delete(payload.groupDate);
      state.projSelected.clear();
      resetMovePanelState();
      await loadProjects();
      toast("已移动 " + movedCount + " 个项目");
    } catch (err) {
      toast("移动失败：" + err.message, true);
    }
  }

  /* ── 模型接入 ──────────────────────────────────────── */

  function loadModelSettings() {
    let saved = {};
    try { saved = JSON.parse(lsGet(LS_MODEL) || "{}"); } catch (e) { saved = {}; }
    return {
      provider: saved.provider || "deepseek",
      baseUrl: saved.baseUrl || "",
      apiKey: saved.apiKey || "",
      model: saved.model || "",
      useAi: saved.useAi === undefined ? true : Boolean(saved.useAi),
      betaUseAi: Boolean(saved.betaUseAi),
      probeLinks: saved.probeLinks === undefined ? true : Boolean(saved.probeLinks),
      includePkgAppendix: saved.includePkgAppendix === undefined ? true : Boolean(saved.includePkgAppendix),
    };
  }

  function updateModelBadge() {
    const badge = $("modelBadge");
    if (!badge) return;
    const ready = hasAiAuth();
    const prov = $("provider") ? $("provider").value : "";
    const meta = (state.providers && state.providers[prov]) || {};
    const lbl = meta.label || prov || "已配置";
    badge.textContent = ready ? ("已就绪 · " + lbl) : "未配置";
    if (badge.classList && typeof badge.classList.toggle === "function") {
      badge.classList.toggle("on", ready);
    }
  }

  function saveModelSettings() {
    lsSet(LS_MODEL, JSON.stringify({
      provider: $("provider").value,
      baseUrl: $("baseUrl").value,
      apiKey: $("apiKey").value,
      model: $("model").value,
      useAi: $("useAi") ? Boolean($("useAi").checked) : true,
      betaUseAi: Boolean($("betaUseAi") && $("betaUseAi").checked),
      probeLinks: $("probeLinks") ? Boolean($("probeLinks").checked) : true,
      includePkgAppendix: $("includePkgAppendix") ? Boolean($("includePkgAppendix").checked) : true,
    }));
    updateModelBadge();
  }

  function scheduleModelSave() {
    if (modelSaveTimer) clearTimeout(modelSaveTimer);
    modelSaveTimer = setTimeout(() => {
      modelSaveTimer = null;
      saveModelSettings();
    }, MODEL_SAVE_MS);
  }

  function canUseKeylessAi() {
    const prov = $("provider") ? $("provider").value : "";
    const meta = state.providers && state.providers[prov];
    if (prov === "ollama" || (meta && meta.requiresKey === false)) return true;
    const raw = $("baseUrl") ? $("baseUrl").value.trim() : "";
    if (!raw) return false;
    try {
      const u = new URL(raw);
      if (u.protocol !== "http:" && u.protocol !== "https:") return false;
      const host = (u.hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
      return host === "localhost" || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host);
    } catch (e) {
      return false;
    }
  }

  function hasAiAuth() {
    if ($("provider") && $("provider").value === "custom" && !($("baseUrl") && $("baseUrl").value.trim())) {
      return false;
    }
    return Boolean($("apiKey") && $("apiKey").value.trim()) || canUseKeylessAi();
  }

  function applyProvider(name, skipSave) {
    const p = state.providers[name];
    if (!p) return;
    $("providerNote").textContent = p.note || "";
    if (name !== "custom") {
      $("baseUrl").value = p.baseUrl || "";
      // 不再硬绑列表第一个：用户手填过、且这个服务商也提供的模型就保留；
      // 留空或不属于当前服务商时才回落到该服务商的快速档（p.default）。
      const cur = $("model").value.trim();
      const known = (p.models || []).indexOf(cur) >= 0;
      if (!cur || !known) $("model").value = p.default || (p.models && p.models[0]) || "";
    }
    fillModelList(p.models || []);
    if (!skipSave) saveModelSettings();
    else updateModelBadge();
  }

  /* 把模型名灌进 datalist。input 本身仍可自由手填——
   * 有些网关的 /models 不返回你实际有权限的模型，硬做成下拉会把人卡死。 */
  function fillModelList(models) {
    const list = $("modelList");
    list.innerHTML = "";
    (models || []).forEach((m) => {
      const o = el("option");
      o.value = m;
      list.appendChild(o);
    });
  }

  async function fetchModels() {
    const out = $("modelResult");
    const reqProvider = $("provider").value;
    const reqBase = $("baseUrl").value.trim();
    if (reqProvider === "custom" && !reqBase) {
      out.className = "mini bad";
      out.textContent = "自定义服务商请先填写接口地址（Base URL）";
      return;
    }
    out.className = "mini";
    out.textContent = "正在拉取…";
    $("btnModels").disabled = true;
    try {
      const res = await postJson("/models", {
        provider: reqProvider,
        baseUrl: reqBase,
        apiKey: $("apiKey").value.trim(),
      }, 30000);
      if ($("provider").value !== reqProvider || $("baseUrl").value.trim() !== reqBase) return;
      const models = (res && res.models) || [];
      if (models.length) {
        fillModelList(models);
        // 仅在模型名为空时自动填入推荐值，绝不覆盖用户手动填写的自定义模型名
        if (!$("model").value.trim()) {
          $("model").value = res.defaultModel || models[0];
          saveModelSettings();
        }
        out.className = "mini ok";
        out.textContent = (res.source === "remote" ? "已拉取 " + models.length + " 个模型" : "预置 " + models.length + " 个模型（拉取失败）")
          + (res.note ? " · " + res.note : "");
      } else {
        out.className = "mini bad";
        out.textContent = (res && (res.note || res.error)) || "没有拿到模型列表，请直接手填模型名";
      }
    } catch (err) {
      if ($("provider").value !== reqProvider || $("baseUrl").value.trim() !== reqBase) return;
      out.className = "mini bad";
      out.textContent = "失败：" + err.message;
    } finally {
      $("btnModels").disabled = false;
    }
  }

  async function testConnection() {
    const out = $("testResult");
    if ($("provider").value === "custom" && !$("baseUrl").value.trim()) {
      out.className = "mini bad";
      out.textContent = "自定义服务商请先填写接口地址（Base URL）";
      return;
    }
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
        out.textContent = "连接正常 · 实际使用 " + res.model + " · 回复：" + (res.reply || "(空)");
        // 测通之后立刻把该服务商的模型列表拉出来，模型由用户自己挑；
        // 留空时后端按服务商回落快速档，不替用户锁死某个模型。
        fetchModels();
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

  /* ── Beta 包解析 ────────────────────────────────────
   * 开关状态存在服务端磁盘上（两个宿主共享），所以这里每次都是现读现写，
   * 不在前端做缓存——否则面板切了、别处看到旧值。
   */
  const BETA_MAX = 600 * 1024 * 1024;

  function paintBeta(state) {
    const badge = $("betaBadge");
    const toggle = $("betaToggle");
    if (!badge || !toggle) return;
    const on = Boolean(state && state.enabled);
    toggle.checked = on;
    badge.textContent = on ? "已开启" : "已关闭";
    badge.classList.toggle("on", on);
    const note = $("betaNote");
    if (note) {
      if (state && state.degraded) {
        note.className = "mini bad";
        note.textContent = "开关状态文件读不出来，已按默认值处理（本机共享的 ~/.privacy-compliance/beta.json）";
      } else if (state && state.source === "env") {
        note.className = "mini";
        note.textContent = "当前由环境变量 BETA_PACKAGE_ANALYSIS_ENABLED 决定；勾选后以本机状态为准。";
      } else {
        note.className = "mini";
        note.textContent = "开关本机生效，无需重启。建议顺序：先导入隐私政策 → 再解析安装包 → 最后开始检测。";
      }
    }
  }

  async function loadBeta() {
    try {
      paintBeta(await getJson("/beta"));
    } catch (err) {
      paintBeta({ enabled: false, degraded: true });
    }
  }

  async function setBeta(on) {
    const note = $("betaNote");
    try {
      paintBeta(await postJson("/beta", { enabled: Boolean(on) }));
      if (note && !note.classList.contains("bad")) {
        note.className = on ? "mini ok" : "mini";
        note.textContent = on ? "已开启，现在可以导入安装包。" : "已关闭。";
      }
    } catch (err) {
      paintBeta({ enabled: false });
      if (note) { note.className = "mini bad"; note.textContent = "开关保存失败：" + err.message; }
    }
  }

  async function betaParse() {
    if (state.busy) {
      toast(state.busy === "analyze" ? "正在执行合规检测，请稍候或先取消检测" : "当前有任务正在执行，请稍候", true);
      return;
    }
    const out = $("betaOut");
    const hint = $("betaResult");
    const fileList = Array.from(($("betaFile").files) || []);
    $("betaSummary").className = "beta-sum hidden";
    $("betaFindings").className = "beta-findings hidden";
    $("betaRawWrap").className = "beta-raw-wrap hidden";
    hint.className = "mini";
    hint.textContent = "";
    if (!fileList.length) {
      hint.className = "mini bad";
      hint.textContent = "请先选择 .apk / .ipa / .hap / .wxapkg / 分包 .zip 文件";
      return;
    }
    const isMulti = fileList.length > 1;
    if (isMulti) {
      const badFile = fileList.find((f) => !/\.(wxapkg|wxa)$/i.test(f.name || ""));
      if (badFile) {
        hint.className = "mini bad";
        hint.textContent = "仅微信小程序包（.wxapkg / .wxa）支持多文件合并解析；其他安装包请单选";
        return;
      }
    }
    const totalSize = fileList.reduce((acc, f) => acc + (f.size || 0), 0);
    if (totalSize > BETA_MAX) {
      hint.className = "mini bad";
      hint.textContent = "文件超过 600MiB 上限，已拒绝解析";
      return;
    }
    const file = fileList[0];
    const displayName = isMulti ? (file.name + " 等 " + fileList.length + " 个分包") : file.name;
    const runToken = {};
    state.busy = "beta";
    state.busyToken = runToken;
    const generation = viewGeneration;
    const project = state.project;
    $("btnBetaParse").disabled = true;
    hint.textContent = "正在上传并解析…";
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    state.activeCtrl = ctrl;
    const prog = createProgressUi("beta", ctrl);
    try {
      // 带上当前平台口径与政策正文：口径一致才能对上规则库，
      // 政策原文能让「包里检出、政策没提」的 SDK 直接给出方向。
      // AI 研判直接用「AI 语义研判」那张卡的 Key/模型，不另设一套凭据——
      // 两处填不同的 Key 是纯粹的自找麻烦。
      const useAiChecked = Boolean($("betaUseAi") && $("betaUseAi").checked);
      if (useAiChecked && $("provider") && $("provider").value === "custom" && !$("baseUrl").value.trim()) {
        toast("自定义服务商请先填写接口地址（Base URL），本次仅做静态解析", true);
      }
      const useAi = useAiChecked && hasAiAuth();
      // 政策正文优先用文本框里的；导入的是 docx/pdf 时文本框是空的，
      // 就把文件本身交给后端解成文本 —— 否则「政策 + 安装包一起分析」名存实亡。
      const rawInputText = $("policyText").value.trim();
      const hasPolicyFile = Boolean(state.policy && state.policy.fileBase64);
      const opts = {
        name: displayName,
        platform: $("platform").value,
        standard: $("standard").value,
        policy: (!rawInputText && hasPolicyFile) ? "" : (rawInputText || (state.policy && state.policy.text) || ""),
        sdkText: $("i_sdk").value,
        useAi: useAi,
        probeLinks: Boolean($("probeLinks") && $("probeLinks").checked),
        apiKey: useAi ? $("apiKey").value.trim() : "",
        baseUrl: $("baseUrl").value.trim(),
        model: $("model").value.trim(),
      };
      if (isMulti) {
        opts.parts = fileList.map((f) => ({ name: f.name, size: f.size }));
      }
      const wxidVal = ($("betaWxid") && $("betaWxid").value.trim()) || "";
      if (wxidVal) opts.wxid = wxidVal;
      if (!rawInputText && hasPolicyFile) {
        opts.policyBase64 = state.policy.fileBase64;
        opts.policyName = state.policy.fileName;
      } else if (state.policy && Array.isArray(state.policy.hyperlinks) && state.policy.hyperlinks.length) {
        opts.hyperlinks = state.policy.hyperlinks;
      }
      const res = await postArtifactStream(isMulti ? fileList : file, opts, 630000, {
        externalCtrl: ctrl,
        onProgress: (evt) => prog.update(evt.percent, evt.text),
      });
      if (generation !== viewGeneration || project !== state.project) return;
      if (res && (res.cancelled || res.code === "cancelled")) {
        hint.className = "mini";
        hint.textContent = "已取消解析";
        return;
      }
      if (res && res.ok === false) {
        hint.className = "mini bad";
        hint.textContent = (res.code === "beta-disabled" ? "Beta 未开启：" : "解析失败：") + (res.error || "未知错误");
        $("betaRawWrap").className = "beta-raw-wrap";
        out.textContent = JSON.stringify(res, null, 1);
        return;
      }
      // 解析结果留着给「开始检测」用：政策侧研判要拿包内事实做交叉核对，
      // 并把逐项证据挂到结果行上（只作证据，不改结论）。
      res.aiCrossChecked = Boolean(res.crossChecked && res.ai && res.ai.used);
      state.artifact = res;
      hint.className = "mini ok";
      const st = res.judgeStats || {};
      const appx = $("pkgAppendixWrap");
      if (appx && appx.classList) appx.classList.remove("hidden");
      const ai = res.ai || {};
      let tail = "";
      if (useAi) {
        tail = ai.used
          ? " · AI 研判 " + ai.aiJudged + " 项"
          : " · AI 未生效（" + (ai.reason || "未知原因") + "）";
      }
      hint.textContent = "解析完成 · " + (res.format || "?") +
        (st.total ? " · 命中 " + st.total + " 项待核实" : " · 未命中检测项") + tail;
      // 内容匹配：口径跟着安装包格式走。拿 APK 却按公众号口径判，规则库与证据
      // 就对不上（97 项与 184 项里同一个编号指向不同检测项）。服务端已按格式重判，
      // 这里把界面口径一并切过去——用户随后仍可手动改回。
      const usedPlatform = res.platform || res.detectedPlatform || "";
      const sel = $("platform");
      const hasOption = Array.from(sel.options).some((o) => o.value === usedPlatform);
      if (usedPlatform && hasOption && usedPlatform !== sel.value) {
        const fromLabel = platformMeta(sel.value).label;
        sel.value = usedPlatform;
        sel.dispatchEvent(new Event("change", { bubbles: true }));
        hint.textContent += " · 检测口径已从「" + fromLabel + "」切到「" +
          platformMeta(usedPlatform).label + "」（按安装包格式）";
      }
      const filledInfo = fillInfoFromArtifact(res);
      if (filledInfo.conflicts.length) {
        hint.textContent += " · 信息清单有 " + filledInfo.conflicts.length +
          " 项与安装包不一致，已保留你填的值";
      }
      paintBetaResult(res);
      if (res.policyError) {
        hint.textContent += " · 政策文件解析失败（" + res.policyError + "），未做政策交叉核对";
      } else if (res.crossChecked) {
        hint.textContent += " · 已与隐私政策交叉核对";
      } else {
        hint.textContent += " · 未提供隐私政策，仅输出包内证据（先导入隐私政策再解析，AI 才能做政策×包内交叉核对）";
      }
    } catch (err) {
      if (generation !== viewGeneration || project !== state.project) return;
      if (err && err.cancelled) {
        hint.className = "mini";
        hint.textContent = "已取消解析";
        return;
      }
      hint.className = "mini bad";
      hint.textContent = "解析失败：" + err.message;
    } finally {
      if (state.activeCtrl === ctrl) state.activeCtrl = null;
      prog.finish();
      if (state.busyToken === runToken) {
        state.busy = "";
        state.busyToken = null;
        $("btnBetaParse").disabled = false;
      }
    }
  }

  // 解析结果结构化呈现：概览 + 逐项证据。
  // 不直接铺 JSON —— 使用者要的是「哪几项该去抓包」，不是键值对。
  const BETA_KIND_LABEL = {
    permission: "权限声明", sdk: "第三方 SDK", manifest: "Manifest 配置",
    usage: "用途说明", capability: "隐私接口", framework: "第三方框架",
    api: "代码引用", "usage-missing": "缺用途说明", policy: "政策入口",
    "privacy-manifest": "iOS 隐私清单",
    "permission-unused": "权限未用到", cross: "政策交叉核对",
    "call-chain": "敏感调用链", autostart: "自启动/关联启动",
    endpoint: "网络端点", "macho-symbol": "Mach-O 符号",
    "miniapp-privacy": "小程序隐私配置",
    packer: "加固/跨端架构", "sdk-gate": "SDK合规门禁",
    feature: "业务功能提取",
  };
  const BETA_SUGGEST_CLS = {
    "倾向不符合": "bad", "需实测": "warn", "倾向符合": "ok",
  };

  /**
   * 把安装包里读出的四项（包名/大小/版本/签名）灌进「报告 2.1 表信息」。
   *
   * 只填空着的格子：用户可能已经手填过、或改过包名想用别的写法，
   * 一刀切覆盖会把他们刚敲进去的东西冲掉。要强制刷新就手动清空再解析。
   */
  function fillInfoFromArtifact(res) {
    const man = res.manifest || {};
    const sig = res.signature || {};
    const pairs = [
      // iOS 的包名是 bundleId，版本要连构建号写「3.2.0（10）」
      ["i_package",    man.package || res.bundleId || res.appId || ""],
      ["i_size",       res.appSize || ""],
      ["i_version",    man.versionName || res.versionFull || res.versionName || ""],
      ["i_signature",  sig.signatureInfo || res.signatureInfo || ""],
    ];
    const filled = [];
    const conflicts = [];
    for (const [id, val] of pairs) {
      if (!val) continue;
      const el = $(id);
      if (!el) continue;
      const cur = el.value.trim();
      // 用户手填过的值不覆盖；但内容与安装包不一致时要报出来，
      // 否则「报告里写的版本号」和「实际检测的包」对不上也没人发现。
      if (cur && cur !== val) { conflicts.push(id); continue; }
      if (cur) continue;
      el.value = val;
      filled.push(val);
    }
    if (filled.length) {
      // 触发现有 autosave：input 事件不会被程序赋值触发，得手动派发
      $("i_package").dispatchEvent(new Event("input", { bubbles: true }));
    }
    // 自签名 / 有效期 / 签名方案：只读提示，进 2.1 信息清单这一栏，
    // 不塞进报告表格（模板那一格只放证书主题，格式不能改）。
    const note = $("i_signature_note");
    if (note) {
      const parts = [];
      if (sig.summary) parts.push(sig.summary);
      else if (sig.selfSigned === true) parts.push("自签名证书");
      if (sig.expired === true) parts.push("证书已过期");
      if (sig.error) parts.push("读取异常：" + sig.error);
      note.textContent = parts.length ? "安装包证书：" + parts.join("；") : "";
    }
    return { filled: filled.length, conflicts: conflicts };
  }

  /** 换项目 / 新建项目时把包证据连同界面一起清掉。
   *  安装包事实刻意不进存档（解析承诺不落盘），所以载入存档后必须显式说明
   *  「本项目没有关联安装包」，而不是让上一个项目的证据悄悄混进来。 */
  function resetArtifactUi(msg) {
    state.artifact = null;
    const sum = $("betaSummary");
    if (sum) { sum.className = "beta-sum hidden"; sum.innerHTML = ""; }
    const list = $("betaFindings");
    if (list) { list.className = "beta-findings hidden"; list.innerHTML = ""; }
    const raw = $("betaRawWrap");
    if (raw) raw.className = "beta-raw-wrap hidden";
    const dump = $("betaOut");
    if (dump) dump.textContent = "";
    const hint = $("betaResult");
    if (hint) { hint.className = "mini"; hint.textContent = msg || ""; }
    const file = $("betaFile");
    if (file) { try { file.value = ""; } catch (e) { /* 某些浏览器不允许清空，忽略 */ } }
    const bHint = $("betaFileHint");
    if (bHint) bHint.textContent = "拖入 .apk / .ipa / .hap / .wxapkg 或点击选择";
    const bDrop = $("betaDrop");
    if (bDrop && bDrop.querySelector) {
      const dz = bDrop.querySelector(".pkg-dropzone");
      if (dz && dz.classList) dz.classList.remove("has-files");
    }
    const note = $("i_signature_note");
    if (note) note.textContent = "";
    const appx = $("pkgAppendixWrap");
    if (appx && appx.classList) appx.classList.add("hidden");
  }

  function paintBetaResult(res) {
    const sum = $("betaSummary");
    const list = $("betaFindings");
    const raw = $("betaRawWrap");
    const st = res.judgeStats || {};
    const facts = [];
    const man = res.manifest || {};
    const appLabel = res.appName || man.label || "";
    if (appLabel && !String(appLabel).startsWith("@0x") && !String(appLabel).startsWith("$string:")) facts.push("应用 " + appLabel);
    const ident = res.bundleId || man.package || res.appId || "";
    if (ident) facts.push((res.format === "wxapkg" ? "AppID " : "包名 ") + ident);
    const ver = res.versionName || man.versionName || "";
    if (ver) facts.push("版本 " + ver);
    if (res.appSize) facts.push("大小 " + res.appSize);
    if (res.format === "hap" && Number(res.moduleCount) > 1) {
      facts.push("模块 " + res.moduleCount + " 个");
    }
    if (Array.isArray(res.querySchemes) && res.querySchemes.length) {
      facts.push("探测 Scheme " + res.querySchemes.length + " 个");
    }
    if (Array.isArray(res.backgroundModes) && res.backgroundModes.length) {
      facts.push("后台模式 " + res.backgroundModes.join("/"));
    }
    if (res.format === "wxapkg") {
      if (res.packageRole === "plugin") facts.push("小程序插件包");
      else if (res.packageRole === "minigame") facts.push("小游戏包");
      if (Number(res.parts) > 1) facts.push("分包 " + res.parts + " 个");
      if (Number(res.fileCount) > 0) facts.push("文件 " + res.fileCount + " 个");
      const ac = res.appConfig || {};
      const pdLen = Array.isArray(ac.pluginsDetail) ? ac.pluginsDetail.length : 0;
      if (pdLen > 0) facts.push("引用插件 " + pdLen + " 个");
      const jumpLen = (Array.isArray(ac.embeddedAppIdList) ? ac.embeddedAppIdList.length : 0) +
        (Array.isArray(ac.navigateToMiniProgramAppIdList) ? ac.navigateToMiniProgramAppIdList.length : 0);
      if (jumpLen > 0) facts.push("半屏/跳转小程序 " + jumpLen + " 个");
    }
    if (res.platform) facts.push("口径 " + (PLATFORM_META[res.platform] || { label: res.platform }).label);
    if (res.detectedPlatform && res.detectedPlatform !== res.platform) {
      facts.push("识别为 " + (PLATFORM_META[res.detectedPlatform] || { label: res.detectedPlatform }).label);
    }
    const perms = Array.isArray(man.permissions) ? man.permissions : (Array.isArray(res.permissions) ? res.permissions : []);
    if (perms.length) facts.push("权限 " + perms.length + " 项");
    const fwn = (res.thirdPartyFrameworks || []).length;
    if (fwn) facts.push("第三方框架 " + fwn + " 个");

    const kinds = Object.entries(st.byKind || {})
      .map(([k, v]) => (BETA_KIND_LABEL[k] || k) + " " + v).join(" · ");
    sum.className = "beta-sum";
    sum.innerHTML = "";
    const line1 = document.createElement("div");
    line1.className = "beta-facts";
    line1.textContent = facts.join(" ｜ ") || "未读出可展示的元信息";
    sum.appendChild(line1);
    if (kinds) {
      const line2 = document.createElement("div");
      line2.className = "mini";
      line2.textContent = "命中证据：" + kinds +
        (st.suspectedNonconform ? " ｜ 倾向不符合 " + st.suspectedNonconform + " 项" : "") +
        " ｜ 全部为待核实，需抓包确认";
      sum.appendChild(line2);
    }
    const feats = Array.isArray(res.features) ? res.features : [];
    if (feats.length) {
      const fLine = document.createElement("div");
      fLine.className = "mini";
      fLine.textContent = "识别业务功能 " + feats.length + " 项：" +
        feats.slice(0, 8).map((x) => (x && x.name ? x.name : "") + (x && x.hasShakeSignal ? "[疑似摇一摇]" : "")).filter(Boolean).join("、") +
        (feats.length > 8 ? " 等" : "");
      sum.appendChild(fLine);
    }
    if (res.packer && res.packer.packed) {
      const pLine = document.createElement("div");
      pLine.className = "mini bad";
      pLine.textContent = res.packer.warning || ("检出加固壳：" + ((res.packer.packers || []).join("、")));
      sum.appendChild(pLine);
    }
    const pkr = res.packer || {};
    const xpFw = Array.isArray(pkr.frameworks) ? pkr.frameworks : [];
    const xpApis = Array.isArray(pkr.crossPlatformApis) ? pkr.crossPlatformApis : [];
    if (xpFw.length || xpApis.length) {
      const xParts = [];
      if (xpFw.length) xParts.push("跨端架构：" + xpFw.join("、"));
      if (xpApis.length) xParts.push("敏感跨端 API：" + xpApis.slice(0, 6).join("、") + (xpApis.length > 6 ? " 等" : ""));
      const xLine = document.createElement("div");
      xLine.className = "mini";
      xLine.textContent = xParts.join(" ｜ ");
      sum.appendChild(xLine);
    }
    const pr = res.pierce || null;
    if (pr) {
      const prParts = [];
      if (pr.realApplication) prParts.push("真实 Application " + pr.realApplication);
      const prSdks = Array.isArray(pr.sdkIds) ? pr.sdkIds : [];
      if (prSdks.length) prParts.push("还原 SDK " + prSdks.length + " 个（" + prSdks.slice(0, 6).join("、") + (prSdks.length > 6 ? " 等" : "") + "）");
      const prDex = Array.isArray(pr.hiddenDex) ? pr.hiddenDex : [];
      if (prDex.length) prParts.push("伪装/嵌套 DEX " + prDex.length + " 个");
      if (pr.nativeDomainsCount > 0) prParts.push("原生 SO 域名 " + pr.nativeDomainsCount + " 个");
      if (pkr.packed && pr.arscStrings > 0) prParts.push("ARSC 字符串 " + pr.arscStrings + " 条");
      if (prParts.length) {
        const prLine = document.createElement("div");
        prLine.className = "mini";
        prLine.textContent = "静态破壳穿透：" + prParts.join(" · ");
        sum.appendChild(prLine);
      }
    }
    const gates = ((res.dexGraph && res.dexGraph.sdkComplianceGates) || []).concat(
      (res.macho && res.macho.sdkComplianceGates) || [],
      res.sdkComplianceGates || []
    );
    if (gates.length) {
      const gMiss = gates.filter((g) => g && g.status === "missing");
      const gOk = gates.filter((g) => g && g.status === "present");
      const gBad = gMiss.some((g) => g && g.suggested === "倾向不符合");
      const gParts = [];
      if (gMiss.length) gParts.push("未见前置 " + gMiss.length + " 项（" + gMiss.slice(0, 4).map((g) => g.sdkName || g.sdkId || "").filter(Boolean).join("、") + (gMiss.length > 4 ? " 等" : "") + "）");
      if (gOk.length) gParts.push("已见前置 " + gOk.length + " 项");
      if (gParts.length) {
        const gLine = document.createElement("div");
        gLine.className = "mini" + (gBad ? " bad" : "");
        gLine.textContent = "SDK 合规门禁：" + gParts.join(" ｜ ");
        sum.appendChild(gLine);
      }
    }
    const nsc = man.networkSecurityDetail || null;
    if (nsc) {
      const ctDoms = Array.isArray(nsc.cleartextDomains) ? nsc.cleartextDomains : [];
      if (nsc.baseCleartext || nsc.trustUserCerts || ctDoms.length) {
        const nParts = [];
        if (nsc.baseCleartext) nParts.push("全局允许 HTTP 明文流量");
        if (nsc.trustUserCerts) nParts.push("信任用户自装 CA 证书");
        if (ctDoms.length) nParts.push("明文白名单域名 " + ctDoms.length + " 个（" + ctDoms.slice(0, 3).join("、") + (ctDoms.length > 3 ? " 等" : "") + "）");
        if (nsc.entry) nParts.push("配置 " + nsc.entry);
        const nLine = document.createElement("div");
        nLine.className = "mini" + (nsc.baseCleartext ? " bad" : "");
        nLine.textContent = "网络安全配置：" + nParts.join(" ｜ ");
        sum.appendChild(nLine);
      }
    }
    const mr = res.miniappRisks || null;
    if (mr && typeof mr === "object") {
      const mParts = [];
      const euN = Array.isArray(mr.earlyUngatedCalls) ? mr.earlyUngatedCalls.length : 0;
      const plN = Array.isArray(mr.pollingCalls) ? mr.pollingCalls.length : 0;
      const fsN = Array.isArray(mr.forcedOpenSetting) ? mr.forcedOpenSetting.length : 0;
      const skArr = Array.isArray(mr.sensitiveStorageKeys) ? mr.sensitiveStorageKeys : [];
      const jjN = Array.isArray(mr.jsJumpTargets) ? mr.jsJumpTargets.length : 0;
      const vpN = Array.isArray(mr.vagueAuthPrompts) ? mr.vagueAuthPrompts.length : 0;
      if (euN) mParts.push("启动/首屏未门禁调用 " + euN + " 处");
      if (plN) mParts.push("定时器轮询 " + plN + " 处");
      if (fsN) mParts.push("拒绝后强制引导授权 " + fsN + " 处");
      if (skArr.length) mParts.push("敏感本地缓存 " + skArr.length + " 项");
      if (jjN) mParts.push("代码跳转小程序 " + jjN + " 个");
      if (vpN) mParts.push("模糊授权用途 " + vpN + " 处");
      if (mParts.length) {
        const hasHigh = plN > 0 || fsN > 0 || skArr.some((x) => x && x.severity === "high") || vpN > 0;
        const mLine = document.createElement("div");
        mLine.className = "mini" + (hasHigh ? " bad" : "");
        mLine.textContent = "调用行为风险：" + mParts.join(" · ");
        sum.appendChild(mLine);
      }
    }
    const appx = $("pkgAppendixWrap");
    if (appx && appx.classList) {
      if (state.artifact) appx.classList.remove("hidden");
      else appx.classList.add("hidden");
    }
    const ai = res.ai || {};
    if (ai.reason) {
      const w = document.createElement("div");
      w.className = "mini" + (ai.used ? "" : " bad");
      w.textContent = "AI 研判：" + ai.reason;
      sum.appendChild(w);
    } else if (ai.used) {
      const parts = Object.entries(ai.byAiConclusion || {})
        .map(([k, v]) => k + " " + v).join(" · ");
      const w = document.createElement("div");
      w.className = "mini";
      w.textContent = "AI 研判 " + ai.aiJudged + " 项" +
        (parts ? "：" + parts : "") + " ｜ 建议结论须本人确认后写入报告";
      sum.appendChild(w);
      if ((ai.failedBatches || []).length) {
        const f = document.createElement("div");
        f.className = "mini bad";
        f.textContent = "以下批次未取得 AI 结论：" + ai.failedBatches.join("；");
        sum.appendChild(f);
      }
    }
    if (res.platformWarning) {
      const w = document.createElement("div");
      w.className = "mini bad";
      w.textContent = res.platformWarning;
      sum.appendChild(w);
    }
    if (res.error) {
      const w = document.createElement("div");
      w.className = "mini bad";
      w.textContent = "解析提示：" + res.error;
      sum.appendChild(w);
    }
    if (res.judgeError) {
      const w = document.createElement("div");
      w.className = "mini bad";
      w.textContent = "判定层出错：" + res.judgeError;
      sum.appendChild(w);
    }

    const findings = res.findings || [];
    if (!findings.length) {
      list.className = "beta-findings hidden";
    } else {
      list.className = "beta-findings";
      list.innerHTML = "";
      findings.forEach((f) => {
        const row = document.createElement("div");
        row.className = "beta-finding";
        const hd = document.createElement("div");
        hd.className = "beta-finding-hd";
        const no = document.createElement("code");
        no.textContent = f.no;
        hd.appendChild(no);
        const tt = document.createElement("span");
        tt.className = "beta-finding-title";
        tt.textContent = f.title || "";
        hd.appendChild(tt);
        const badge = document.createElement("span");
        badge.className = "badge " + (BETA_SUGGEST_CLS[f.suggested] || "");
        badge.textContent = f.suggested || "需实测";
        hd.appendChild(badge);
        const kind = document.createElement("span");
        kind.className = "mini";
        kind.textContent = BETA_KIND_LABEL[f.kind] || f.kind || "";
        hd.appendChild(kind);
        row.appendChild(hd);

        const ev = document.createElement("ul");
        ev.className = "beta-ev";
        (f.evidence || []).slice(0, 4).forEach((e) => {
          const li = document.createElement("li");
          li.textContent = e;
          ev.appendChild(li);
        });
        if ((f.evidence || []).length > 4) {
          const li = document.createElement("li");
          li.className = "mini";
          li.textContent = "…另有 " + (f.evidence.length - 4) + " 条证据";
          ev.appendChild(li);
        }
        row.appendChild(ev);
        if (f.ask) {
          const ask = document.createElement("div");
          ask.className = "beta-ask";
          ask.textContent = "待核实：" + f.ask;
          row.appendChild(ask);
        }
        // AI 建议：单独一块并标注来源，避免被当成已核实的结论
        if (f.ai || f.aiConclusion) {
          const box = document.createElement("div");
          box.className = "beta-ai";
          const hd = document.createElement("div");
          hd.className = "beta-ai-hd";
          const tag = document.createElement("span");
          tag.className = "badge " + (f.aiConclusion === "不符合" ? "bad"
            : f.aiConclusion === "符合" ? "ok" : "warn");
          tag.textContent = "AI 建议：" + (f.aiConclusion || "待核实");
          hd.appendChild(tag);
          if (f.ai && typeof f.ai.confidence === "number") {
            const cf = document.createElement("span");
            cf.className = "mini";
            cf.textContent = "置信度 " + Math.round(f.ai.confidence * 100) + "%";
            hd.appendChild(cf);
          }
          box.appendChild(hd);
          if (f.aiReason) {
            const p1 = document.createElement("div");
            p1.className = "beta-ai-reason";
            p1.textContent = f.aiReason;
            box.appendChild(p1);
          }
          if (f.ai && f.ai.evidence) {
            const p2 = document.createElement("div");
            p2.className = "mini";
            p2.textContent = "引用事实：" + f.ai.evidence;
            box.appendChild(p2);
          }
          if (f.ai && f.ai.advice && f.aiConclusion !== "符合") {
            const p3 = document.createElement("div");
            p3.className = "beta-ai-advice";
            p3.textContent = "怎么测/怎么改：" + f.ai.advice;
            box.appendChild(p3);
          }
          row.appendChild(box);
        } else if (f.aiNote) {
          const note = document.createElement("div");
          note.className = "mini";
          note.textContent = f.aiNote;
          row.appendChild(note);
        }
        list.appendChild(row);
      });
    }

    // 原始 JSON 自查用。`out` 是 betaParse 里的局部变量，在这里取不到——
    // 之前写成 `out.textContent`，函数每次都在最后一行抛 ReferenceError，
    // 被 betaParse 的 catch 捕获后显示「解析失败」，而结果其实已经渲染好了。
    // 用户看到的是「失败了」+ 一份完整结果，属于最难排查的那种错。
    raw.className = "beta-raw-wrap";
    const dump = $("betaOut");
    if (dump) dump.textContent = JSON.stringify(res, null, 1);
  }

  /* ── 导入政策 ──────────────────────────────────────── */

  function decodeTextBytes(bytes) {
    if (!bytes || !bytes.length) return "";
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      return new TextDecoder("utf-16le").decode(bytes.subarray(2));
    }
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      return new TextDecoder("utf-16be").decode(bytes.subarray(2));
    }
    try {
      const s = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      return s.charCodeAt(0) === 0xfeff ? s.slice(1) : s;
    } catch (e) {
      try {
        return new TextDecoder("gb18030").decode(bytes);
      } catch (e2) {
        return new TextDecoder("utf-8").decode(bytes);
      }
    }
  }

  function updatePolicyMeta() {
    const pt = $("policyText");
    const meta = $("policyMeta");
    const clr = $("btnClearPolicy");
    const n = pt ? String(pt.value || "").trim().length : 0;
    const fn = (state.policy && state.policy.fileName) ? String(state.policy.fileName).trim() : "";
    const parsedLen = (!n && state.policy && state.policy.text) ? String(state.policy.text).trim().length : 0;
    if (meta) {
      if (n > 0) meta.textContent = "已输入 " + n.toLocaleString() + " 字";
      else if (parsedLen > 0) meta.textContent = "已解析文档 " + parsedLen.toLocaleString() + " 字";
      else if (fn && state.policy && state.policy.fileBase64) meta.textContent = "正在解析文档…";
      else meta.textContent = "";
    }
    if (clr && clr.classList && typeof clr.classList.toggle === "function") {
      clr.classList.toggle("hidden", n === 0 && !fn);
    }
  }

  function syncSearchClear() {
    const clr = $("btnClearSearch");
    const s = $("search");
    if (clr && clr.classList && typeof clr.classList.toggle === "function") {
      clr.classList.toggle("hidden", !(s && String(s.value || "").length > 0));
    }
  }

  function syncExpandBtn(rows) {
    const btn = $("btnToggleExpand");
    if (!btn) return;
    const vis = Array.isArray(rows) ? rows : effectiveRows().filter(passFilter);
    const anyOpen = vis.some((r) => Boolean(state.expanded[r.no]));
    btn.textContent = anyOpen ? "收起全部" : "展开全部";
    btn.disabled = vis.length === 0;
  }

  function markArtifactPolicyDirty() {
    if (state.artifact) {
      state.artifact.crossChecked = false;
      state.artifact.aiCrossChecked = false;
    }
  }

  function readFile(file) {
    if (!file) return;
    if (!/\.(docx|pdf|txt|md)$/i.test(file.name || "")) {
      toast("不支持的文件格式，请上传 .docx / .pdf / .txt / .md", true);
      return;
    }
    const generation = viewGeneration;
    const reader = new FileReader();
    reader.onload = () => {
      if (generation !== viewGeneration) return;
      const text = String(reader.result || "");
      const base64 = text.includes(",") ? text.slice(text.indexOf(",") + 1) : text;
      const curPolicy = { fileName: file.name, fileBase64: base64, text: "", hyperlinks: [] };
      state.policy = curPolicy;
      markArtifactPolicyDirty();
      $("fileName").textContent = file.name + " · " + Math.round(file.size / 1024) + " KB";
      if (/\.(txt|md)$/i.test(file.name)) {
        try {
          const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
          const decoded = decodeTextBytes(bytes);
          $("policyText").value = decoded;
          // 文本要一并存进 state.policy：Beta 包解析靠它做政策交叉核对，
          // 只填文本框会让「政策 + 安装包一起分析」拿不到政策。
          curPolicy.text = decoded;
          updatePolicyMeta();
        } catch (e) { /* 保留空文本即可 */ }
        $("analyzeNote").textContent = "";
        scheduleSave("file");
      } else {
        // docx/pdf 不在前端解，清空文本框并异步预解析，确保未点击检测就离开也能保存全文与超链接
        $("policyText").value = "";
        $("analyzeNote").textContent = "";
        updatePolicyMeta();
        postJson("/policy", { fileName: file.name, fileBase64: base64 }, 60000)
          .then((res) => {
            if (generation !== viewGeneration || state.policy !== curPolicy) return;
            if (res && res.ok === false) {
              state.policy = null;
              if ($("fileName")) $("fileName").textContent = "";
              updatePolicyMeta();
              toast("政策文件解析失败：" + (res.error || "无法读取文件"), true);
              return;
            }
            if (res && res.ok && res.policy) {
              curPolicy.text = res.policy.fullText || "";
              curPolicy.hyperlinks = res.policy.hyperlinks || [];
              updatePolicyMeta();
              scheduleSave("file");
            }
          })
          .catch((err) => {
            if (generation !== viewGeneration || state.policy !== curPolicy) return;
            state.policy = null;
            if ($("fileName")) $("fileName").textContent = "";
            updatePolicyMeta();
            toast("政策文件解析失败：" + ((err && err.message) || "网络错误"), true);
          });
      }
    };
    reader.readAsDataURL(file);
  }

  /* ── 检测 ──────────────────────────────────────────── */

  async function analyze() {
    if (state.busy) {
      toast("当前有任务正在执行，请稍候", true);
      return;
    }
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
    const runToken = {};
    state.busy = "analyze";
    state.busyToken = runToken;
    $("btnAnalyze").disabled = true;
    const probeLinks = Boolean($("probeLinks") && $("probeLinks").checked);
    $("analyzeNote").textContent = (probeLinks ? "正在联网核验政策内链接并研判…" : "研判中…（97 项，未开 AI 时约 1 秒）") +
      (state.artifact ? " · 已关联安装包证据 " + ((state.artifact.findings || []).length) + " 项" : "");
    const useAiChecked = Boolean($("useAi") && $("useAi").checked);
    if (useAiChecked && $("provider") && $("provider").value === "custom" && !$("baseUrl").value.trim()) {
      toast("自定义服务商请先填写接口地址（Base URL），本次仅使用规则引擎", true);
    }
    const project = state.project;
    const generation = viewGeneration;
    invalidateReview();
    $("cardExport").classList.add("hidden");

    const tplId = currentTemplateId();
    const payload = {
      platform: $("platform").value,
      standard: $("standard").value,
      useAi: useAiChecked && hasAiAuth(),
      probeLinks: probeLinks,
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
    // 已解析的安装包事实：政策侧 AI 拿它做交叉核对（政策说不收集而包里有对应
    // 权限/SDK → 标待核实并写清抓什么包），逐项证据挂到结果行上。
    // 静态事实只作证据，不参与结论计算 —— 结论仍以本人抓包实测为准。
    if (tplId) payload.templateId = tplId;
    if (state.artifact) payload.artifact = state.artifact;
    if (hasFile && !text) {
      payload.fileBase64 = state.policy.fileBase64;
      payload.fileName = state.policy.fileName;
    } else {
      payload.text = text;
      if (state.policy && Array.isArray(state.policy.hyperlinks) && state.policy.hyperlinks.length
          && (!state.policy.text || text === state.policy.text.trim())) {
        payload.hyperlinks = state.policy.hyperlinks;
      }
    }

    // 政策与安装包的先后顺序不该影响交叉核对：先解析包、后导入政策时，包侧 AI
    // 当时没有政策可对照，这里用现有政策补跑一次（不必重新上传安装包）。
    const analyzeCtrl = typeof AbortController === "function" ? new AbortController() : null;
    state.activeCtrl = analyzeCtrl;
    const prog = createProgressUi("analyze", analyzeCtrl);
    const needCrossRefresh = Boolean(
      state.artifact && payload.useAi && (!state.artifact.crossChecked || state.artifact.aiCrossChecked === false)
    );
    if (needCrossRefresh) {
      try {
        $("analyzeNote").textContent = "正在用隐私政策补跑包侧 AI 研判…";
        prog.update(5, "正在用隐私政策补跑包侧 AI 研判…");
        const refreshed = await postJsonStream("/artifact/ai", {
          artifact: state.artifact,
          platform: payload.platform,
          templateId: tplId || undefined,
          standard: payload.standard,
          probeLinks: payload.probeLinks,
          sdkText: payload.sdkText,
          hyperlinks: payload.hyperlinks || (state.policy && state.policy.hyperlinks) || [],
          policy: text,
          policyBase64: hasFile && !text ? state.policy.fileBase64 : "",
          policyName: hasFile && !text ? state.policy.fileName : "",
          apiKey: payload.apiKey,
          baseUrl: payload.baseUrl,
          model: payload.model,
        }, {
          timeoutMs: 600000,
          externalCtrl: analyzeCtrl,
          onProgress: (evt) => {
            const p = typeof evt.percent === "number" ? 5 + evt.percent * 0.3 : 15;
            prog.update(p, evt.text || "正在补跑包侧 AI 研判…");
          },
        });
        if (refreshed && (refreshed.cancelled || refreshed.code === "cancelled")) {
          if (generation === viewGeneration && project === state.project) {
            $("analyzeNote").textContent = "已取消本次检测";
            toast("已取消检测");
          }
          if (state.activeCtrl === analyzeCtrl) state.activeCtrl = null;
          prog.finish();
          if (state.busyToken === runToken) {
            state.busy = "";
            state.busyToken = null;
            $("btnAnalyze").disabled = false;
          }
          return;
        }
        if (generation !== viewGeneration || project !== state.project) {
          if (state.activeCtrl === analyzeCtrl) state.activeCtrl = null;
          prog.finish();
          if (state.busyToken === runToken) {
            state.busy = "";
            state.busyToken = null;
            $("btnAnalyze").disabled = false;
          }
          return;
        }
        if (refreshed && refreshed.ok !== false && Array.isArray(refreshed.findings)) {
          state.artifact = Object.assign({}, state.artifact, {
            findings: refreshed.findings,
            judgeStats: refreshed.judgeStats || state.artifact.judgeStats,
            ai: refreshed.ai || state.artifact.ai,
            crossChecked: Boolean(refreshed.crossChecked),
            crossPolicySig: refreshed.crossPolicySig || state.artifact.crossPolicySig,
            aiCrossChecked: Boolean(refreshed.crossChecked && refreshed.ai && refreshed.ai.used),
            platform: refreshed.platform || state.artifact.platform,
          });
          payload.artifact = state.artifact;
          if (refreshed.ai && refreshed.ai.links) {
            payload.linksReport = refreshed.ai.links;
          }
          paintBetaResult(state.artifact);
        }
      } catch (err) {
        if (err && err.cancelled) {
          if (generation === viewGeneration && project === state.project) {
            $("analyzeNote").textContent = "已取消本次检测";
            toast("已取消检测");
          }
          if (state.activeCtrl === analyzeCtrl) state.activeCtrl = null;
          prog.finish();
          if (state.busyToken === runToken) {
            state.busy = "";
            state.busyToken = null;
            $("btnAnalyze").disabled = false;
          }
          return;
        }
        // 补跑失败不阻断政策侧检测：包侧证据仍然原样参与交叉核对。
        console.warn("[privacy] 包侧 AI 补跑失败：", err);
      }
    }

    try {
      const res = await postJsonStream("/analyze", payload, {
        timeoutMs: 900000,
        externalCtrl: analyzeCtrl,
        onProgress: (evt) => {
          const baseP = typeof evt.percent === "number" ? evt.percent : 20;
          const mapped = needCrossRefresh ? 35 + baseP * 0.64 : baseP;
          prog.update(mapped, evt.text || "研判中…");
        },
      });
      if (generation !== viewGeneration || project !== state.project) return;
      if (res && (res.cancelled || res.code === "cancelled")) {
        $("analyzeNote").textContent = "已取消本次检测";
        toast("已取消检测");
        return;
      }
      const resTplId = (res && res.templateId) || "";
      if ((overridePlatform && catalogGroup(overridePlatform) !== catalogGroup(payload.platform)) ||
          (overrideTemplateId !== resTplId)) {
        if (res.ok) state.overrides = {};
      }
      if (res.ok) { overridePlatform = payload.platform; overrideTemplateId = resTplId; }
      if (res.ok === false || res.ok === undefined) {
        toast("检测失败：" + (res.error || "未知错误"), true);
        $("analyzeNote").textContent = res.detail ? String(res.detail).slice(-600) : "";
        return;
      }
      state.result = res;
      if (res.policy && res.policy.fullText) {
        state.policy = Object.assign({}, state.policy || {}, {
          text: res.policy.fullText,
          hyperlinks: res.policy.hyperlinks || (state.policy && state.policy.hyperlinks) || [],
        });
      } else if (res.policy && Array.isArray(res.policy.hyperlinks) && state.policy) {
        state.policy.hyperlinks = res.policy.hyperlinks;
      }
      state.filter = "nonconform";
      if (!state.project.name) {
        const guess = $("projectName").value.trim() || $("productName").value.trim();
        state.project.name = guess;
        if (!$("projectName").value.trim() && guess) $("projectName").value = guess;
      }
      renderResult();
      await flushSave("analyze");
      if (generation !== viewGeneration || project !== state.project) return;
      $("cardResult").classList.remove("hidden");
      const stamp = $("stampDate");
      if (stamp) {
        const d = new Date();
        stamp.textContent = d.getFullYear() + "." + String(d.getMonth() + 1).padStart(2, "0") + "." + String(d.getDate()).padStart(2, "0");
      }
      $("cardExport").classList.remove("hidden");
      $("cardResult").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      if (generation !== viewGeneration || project !== state.project) return;
      if (err && err.cancelled) {
        $("analyzeNote").textContent = "已取消本次检测";
        toast("已取消检测");
        return;
      }
      toast("检测失败：" + err.message, true);
    } finally {
      if (state.activeCtrl === analyzeCtrl) state.activeCtrl = null;
      prog.finish();
      if (state.busyToken === runToken) {
        state.busy = "";
        state.busyToken = null;
        $("btnAnalyze").disabled = false;
        if ($("analyzeNote").textContent !== "已取消本次检测") {
          $("analyzeNote").textContent = "";
        }
      }
    }
  }

  function effectiveRows() {
    if (!state.result || !state.result.rows) return [];
    return state.result.rows.map((row) => {
      const ov = state.overrides[row.no];
      if (!ov) return row;
      const merged = Object.assign({}, row, ov, { edited: true });
      if ((merged.conclusion === "符合" || merged.conclusion === "不适用")
          && !Object.prototype.hasOwnProperty.call(ov, "advice")) {
        merged.advice = "无";
      }
      return merged;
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
    const lkCounts = (res.links && res.links.counts) || null;
    const nChars = policy.chars || policy.n_chars || 0;
    $("resultNote").textContent =
      "展开检测项可查看原文摘录和判定口径。「需人工操作」须补充实测证据；「带复核」须核对初判。" +
      " 平台 " + platformMeta(res.platform).label +
      (res.templateName ? " · 模板 " + res.templateName : "") +
      " · 口径 " + (res.standard === "lenient" ? "宽松（只报硬伤）" : "严格（正式报告）") +
      (nChars ? " · 政策 " + nChars + " 字" : "") +
      (res.serviceType === "standard" ? " · 服务类型：常见类型（判 5.3.1.4）" : "") +
      (res.serviceType === "nonstandard" ? " · 服务类型：非常见类型（判 5.3.1.5）" : "") +
      (res.sdk && res.sdk.total ? " · SDK 清单 " + res.sdk.total + " 个，政策未提及 " + res.sdk.missing.length + " 个" : "") +
      (lkCounts && lkCounts.probed ? " · 链接核验 " + lkCounts.probed + " 个（正常 " + ((lkCounts.okPolicy || 0) + (lkCounts.okOther || 0)) + "，异常 " + (lkCounts.broken || 0) + "，待复核 " + ((lkCounts.restricted || 0) + (lkCounts.okSpa || 0)) + "）" : "");

    renderStats();
    renderManual();
    renderLinks(res.links);
    renderTabs();
    renderItems();

    const appx = $("pkgAppendixWrap");
    if (appx && appx.classList) {
      if (state.artifact) appx.classList.remove("hidden");
      else appx.classList.add("hidden");
    }
    const ai = res.ai || {};
    const usage = ai.usage || {};
    const usageNote = (usage.total_tokens ? " · 消耗 " + usage.total_tokens + " tokens" : "")
      + (ai.elapsedMs ? " · " + (ai.elapsedMs / 1000).toFixed(1) + "s" : "");
    $("exportNote").textContent = ai.used
      ? "AI 研判已启用（" + (ai.model || "") + "）" + usageNote + (ai.reason ? " · " + ai.reason : "")
      : "纯规则引擎" + (ai.reason ? " · " + ai.reason : "");
  }

  function linkStatusTag(status) {
    if (status === "ok_policy" || status === "ok_other") return "ok";
    if (status === "broken" || status === "timeout" || status === "blocked_local") return "bad";
    return "warn";
  }

  function renderLinks(report) {
    const box = $("linkBox");
    if (!box) return;
    if (!report || !report.counts || !report.counts.probed) {
      box.className = "source-record link-report hidden";
      box.innerHTML = "";
      return;
    }
    const c = report.counts;
    const items = report.items || [];
    const roleLabel = { sdk_list: "SDK清单页", sdk_policy: "SDK/第三方政策", app_policy: "应用政策/协议", vendor_home: "厂商官网" };
    box.className = "source-record link-report";
    box.innerHTML = "";
    const sum = el("summary", null,
      "政策内含链接核验（已探测 " + c.probed + "/" + c.totalFound + " 个" +
      " · 正常 " + ((c.okPolicy || 0) + (c.okOther || 0)) +
      " · 失效 " + (c.broken || 0) +
      " · 受限/JS页 " + ((c.restricted || 0) + (c.okSpa || 0)) +
      (c.withUndisclosed ? " · 对端含未见于本条上下文的高敏信息 " + c.withUndisclosed : "") +
      "）");
    box.appendChild(sum);
    items.forEach((it) => {
      const row = el("div", "link-row");
      const hd = el("div", "link-hd");
      hd.appendChild(el("span", "tag " + linkStatusTag(it.status), it.statusLabel || it.status || "—"));
      hd.appendChild(el("span", "tag gray", roleLabel[it.role] || "外部链接"));
      if (!it.isHttps) hd.appendChild(el("span", "tag warn", "HTTP明文"));
      hd.appendChild(el("strong", "link-subj", it.subject || it.url || ""));
      row.appendChild(hd);
      const u = el("div", "link-url", it.finalUrl || it.url || "");
      row.appendChild(u);
      const meta = [];
      if (it.title) meta.push("标题：" + it.title);
      if (it.error) meta.push("说明：" + it.error);
      if (it.categories && it.categories.length) meta.push("对端提及：" + it.categories.join("、"));
      if (it.undisclosedHints && it.undisclosedHints.length) meta.push("上下文未见披露：" + it.undisclosedHints.join("、"));
      if (meta.length) row.appendChild(el("div", "link-meta", meta.join(" ｜ ")));
      if (it.excerpt) row.appendChild(el("blockquote", null, it.excerpt));
      box.appendChild(row);
    });
    box.open = Boolean((c.broken || 0) > 0 || (c.withUndisclosed || 0) > 0);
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
    // 卡片单独包一层：比例带也在这个 grid 里，若卡片与它同级，
    // 窄屏按 nth-child 画分隔线会整体错位一格（vbar 占了 child 1）。
    const grid = el("div", "stat-grid");
    const cards = [
      ["总数", c.total, "", "all", true],
      ["不符合", c.nonconform, "bad", "nonconform", true],
      ["其中问题项", c.issue, "bad", "nonconform", false],
      ["建议项", c.suggest, "warn", "nonconform", false],
      ["待核实", c.pending, "warn", "pending", true],
      ["符合", c.conform, "ok", "conform", true],
      ["不适用", c.na, "gray", "na", true],
    ];
    cards.forEach(([k, v, cls, filterKey, showActive]) => {
      const canClick = !(filterKey === "na" && !v);
      const isActive = showActive && state.filter === filterKey;
      const d = el("div", "stat" + (cls ? " " + cls : "") + (canClick ? " clickable" : "") + (isActive ? " active" : ""));
      if (canClick) {
        if (typeof d.setAttribute === "function") {
          d.setAttribute("role", "button");
          d.setAttribute("tabindex", "0");
          d.setAttribute("title", "筛选：" + k);
        }
        const activate = () => {
          state.filter = filterKey;
          renderTabs();
          renderItems();
          renderStats();
        };
        d.onclick = activate;
        d.onkeydown = (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activate();
          }
        };
      }
      d.appendChild(el("div", "k", k));
      d.appendChild(el("div", "v", String(v)));
      grid.appendChild(d);
    });
    wrap.appendChild(grid);
  }

  function renderManual() {
    const box = $("manualBox");
    const strict = state.result.standard === "strict";
    box.replaceChildren(el("strong", null, "项目判定口径：" + (strict ? "严格" : "宽松")), el("span", null, strict ? "检查是否披露、是否一致，以及说明是否具体。" : "重点检查未披露和前后矛盾；功能问题仍须实测。"));
    box.className = "review-standard";
  }

  function effectiveWorkItem(row) {
    const mode = row.mode || "policy";
    const source = row.source || "政策文本";
    const conclusion = row.conclusion;
    if (conclusion === "不适用") return { needed: false, group: "" };
    if (mode === "policy" && source === "政策文本" && (conclusion === "符合" || conclusion === "不符合")) {
      return { needed: false, group: "" };
    }
    if (conclusion === "符合" || conclusion === "不符合") {
      return { needed: true, group: "review" };
    }
    if (mode === "manual") {
      return { needed: true, group: "manual" };
    }
    return { needed: true, group: "review" };
  }

  function renderTabs() {
    const c = counts();
    let manualCount = 0;
    let reviewCount = 0;
    effectiveRows().forEach((r) => {
      const w = effectiveWorkItem(r);
      if (!w.needed) return;
      if (w.group === "manual") manualCount += 1;
      else reviewCount += 1;
    });
    const map = {
      all: c.total, nonconform: c.nonconform, pending: c.pending,
      manual: manualCount,
      review: reviewCount,
      conform: c.conform, na: c.na,
    };
    const wrap = $("tabs");
    wrap.innerHTML = "";
    if (state.filter === "na" && !map.na) state.filter = "all";
    FILTERS.forEach(([key, label]) => {
      const n = map[key] || 0;
      if (key === "na" && !n) return;
      const b = el("button", "tab" + (state.filter === key ? " on" : ""), label + " " + n);
      b.onclick = () => { state.filter = key; renderTabs(); renderItems(); renderStats(); };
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
    if (state.filter === "pending") return row.conclusion === "待核实";
    if (state.filter === "conform") return row.conclusion === "符合";
    if (state.filter === "na") return row.conclusion === "不适用";
    if (state.filter === "manual" || state.filter === "review") {
      const w = effectiveWorkItem(row);
      return Boolean(w.needed && w.group === state.filter);
    }
    return true;
  }

  function renderItems() {
    const wrap = $("items");
    wrap.innerHTML = "";
    const rows = effectiveRows().filter(passFilter);
    syncExpandBtn(rows);
    if (!rows.length) {
      wrap.appendChild(el("p", "mini", "当前筛选下没有条目。"));
      return;
    }
    let lastGroup = null;
    rows.forEach((row) => {
      if (row.group !== lastGroup) {
        const gRaw = String(row.group || row.section || "").replace(/^(5(?:\.\d+)+)(?=[^\s.\d])/, "$1 ");
        wrap.appendChild(el("div", "group-hd", gRaw));
        lastGroup = row.group;
      }
      wrap.appendChild(renderItem(row));
    });
  }

  function renderItem(row) {
    const open = state.expanded[row.no];
    const box = el("div", "item");
    const hd = el("button", "item-hd");
    hd.type = "button"; hd.setAttribute("aria-expanded", String(Boolean(open)));
    hd.appendChild(el("span", "item-no", row.no));
    hd.appendChild(el("span", "item-title", row.title));

    const meta = CONCLUSION[row.conclusion] || { tag: "gray", label: row.conclusion || "—" };
    box.classList.add("c-" + meta.tag);
    const tags = el("span", "tags");
    tags.appendChild(el("span", "tag " + meta.tag, meta.label));
    tags.appendChild(el("span", "tag gray", row.priority || ""));
    const w0 = (state.result.worklist || []).find((x) => x.no === row.no);
    const ew = effectiveWorkItem(row);
    let reviewTag = null;
    if (row.mode === "manual") {
      // 默认人工项：要去号内操作/查历史/截图后补结论；标了 capture 的还得抓包
      tags.appendChild(el("span", "tag warn", row.capture ? "人工 · 需抓包" : "人工操作"));
    } else if (ew.needed && ew.group === "review") {
      reviewTag = el("span", "tag gray", "带复核");
      tags.appendChild(reviewTag);
    }
    const standardTag = el("span", "tag standard-tag", state.result.standard === "strict" ? "严格口径" : "宽松口径");
    tags.appendChild(standardTag);
    if (row.pkg) tags.appendChild(el("span", "tag gray", "有包内证据"));
    if (row.linkChecks && row.linkChecks.length) tags.appendChild(el("span", "tag gray", "外链 " + row.linkChecks.length));
    let editedTag = null;
    if (row.edited) {
      editedTag = el("span", "tag edited", "已改");
      tags.appendChild(editedTag);
    }
    const ensureEditedTag = () => {
      if (editedTag) return;
      editedTag = el("span", "tag edited", "已改");
      tags.appendChild(editedTag);
    };
    const syncReviewTag = (nextConclusion) => {
      if (row.mode === "manual") return;
      const nextEw = effectiveWorkItem(Object.assign({}, row, { conclusion: nextConclusion }));
      const want = Boolean(nextEw.needed && nextEw.group === "review");
      if (want && !reviewTag) {
        reviewTag = el("span", "tag gray", "带复核");
        if (typeof tags.insertBefore === "function") tags.insertBefore(reviewTag, standardTag);
        else tags.appendChild(reviewTag);
      } else if (!want && reviewTag) {
        if (reviewTag.parentNode && typeof reviewTag.parentNode.removeChild === "function") {
          reviewTag.parentNode.removeChild(reviewTag);
        } else if (typeof reviewTag.remove === "function") {
          reviewTag.remove();
        }
        reviewTag = null;
      }
    };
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

    bd.appendChild(kv("本项判定要求", row.requirement));
    const on = row.onsite || w0?.onsite;
    if (on && ew.needed) {
      const steps = el("section", "field-guide");
      steps.appendChild(el("h3", null, "现场操作 · " + (on.kind || w0?.kind || "")));
      if (on.where) steps.appendChild(kv("操作入口", on.where));
      if (on.how?.length) steps.appendChild(kv("操作步骤", on.how));
      if (on.look?.length) steps.appendChild(kv("判定要点", on.look));
      if (on.shot) steps.appendChild(kv("留证位置", on.shot));
      bd.appendChild(steps);
    } else if (ew.needed && w0?.hint) bd.appendChild(kv("现场操作", w0.hint));
    const source = el("details", "source-record");
    source.appendChild(el("summary", null, "政策原文依据（" + (row.evidence || []).length + " 处）"));
    (row.evidence || []).forEach(text => source.appendChild(el("blockquote", null, text)));
    if (!row.evidence?.length) source.appendChild(el("p",null,"未定位到可引用的原文，不代表政策没有披露。"));
    bd.appendChild(source);
    if (row.pkg) {
      const pk = el("details", "source-record");
      pk.appendChild(el("summary", null, "安装包静态证据（初判：" + (row.pkg.suggested || "待核实") + "）"));
      (row.pkg.evidence || []).forEach((t) => pk.appendChild(el("blockquote", null, t)));
      if (!row.pkg.evidence?.length) pk.appendChild(el("p", null, "包内未取到可直接引用的证据。"));
      if (row.pkg.aiReason) pk.appendChild(kv("AI 建议（" + (row.pkg.ai || "待核实") + "）", row.pkg.aiReason));
      if (row.pkg.aiNote) pk.appendChild(kv("AI 说明", row.pkg.aiNote));
      const adoptBtn = el("button", "btn subtle sm", "一键填入测试过程");
      adoptBtn.type = "button";
      adoptBtn.onclick = () => {
        const evList = (row.pkg.evidence || []).slice(0, 4).filter(Boolean);
        const snippet = "【代码侧静态核查线索】"
          + (evList.length ? evList.join("；") : "包内命中静态线索")
          + (row.pkg.aiReason ? "（包侧AI提示：" + row.pkg.aiReason + "）" : "")
          + "。";
        const curOv = state.overrides[row.no] || {};
        const curProc = String(curOv.process !== undefined ? curOv.process : (row.process || "")).trim();
        if (curProc.includes(snippet)) {
          toast("该静态线索已在「测试过程」中");
          return;
        }
        const nextProc = curProc ? (curProc + "\n" + snippet) : snippet;
        setOverride(row.no, { process: nextProc });
        toast("已将包内静态线索填入「测试过程」（结论未变，请结合实测确认）");
      };
      pk.appendChild(adoptBtn);
      pk.appendChild(el("p", null, "静态事实只能证明「包里具备这个能力」，证明不了「运行时真这么干」；结论以抓包实测为准。"));
      bd.appendChild(pk);
    }
    if (row.linkChecks && row.linkChecks.length) {
      const lk = el("details", "source-record link-report");
      lk.appendChild(el("summary", null, "关联外链核验（" + row.linkChecks.length + " 个）"));
      row.linkChecks.forEach((it) => {
        const lr = el("div", "link-row");
        const lhd = el("div", "link-hd");
        lhd.appendChild(el("span", "tag " + linkStatusTag(it.status), it.statusLabel || it.status || "—"));
        if (!it.isHttps) lhd.appendChild(el("span", "tag warn", "HTTP明文"));
        lhd.appendChild(el("strong", "link-subj", it.subject || it.url || ""));
        lr.appendChild(lhd);
        lr.appendChild(el("div", "link-url", it.finalUrl || it.url || ""));
        const meta = [];
        if (it.error) meta.push("说明：" + it.error);
        if (it.categories && it.categories.length) meta.push("对端提及：" + it.categories.join("、"));
        if (it.undisclosedHints && it.undisclosedHints.length) meta.push("上下文未见披露：" + it.undisclosedHints.join("、"));
        if (meta.length) lr.appendChild(el("div", "link-meta", meta.join(" ｜ ")));
        if (it.excerpt) lr.appendChild(el("blockquote", null, it.excerpt));
        lk.appendChild(lr);
      });
      bd.appendChild(lk);
    }
    const spec = el("details", "source-record");
    spec.appendChild(el("summary", null, "检测规范与来源"));
    spec.appendChild(kv("检测标准规范", row.standard));
    spec.appendChild(kv("分类 / 来源", [row.category,row.source].filter(Boolean).join(" · ")));
    if (row.shotHint && !w0?.needed) spec.appendChild(kv("截图指引", row.shotHint));
    bd.appendChild(spec);
    // 结论（保持 className="sublabel" 与 children[0]=<select> 契约 + Apple 一键切换分段胶囊 + 原位更新）
    const cLabel = el("div", "sublabel", "结论");
    const sel = el("select");
    Object.keys(CONCLUSION).forEach((k) => {
      const o = el("option", null, k);
      o.value = k;
      if (k === row.conclusion) o.selected = true;
      sel.appendChild(o);
    });
    const segWrap = el("span", "verdict-seg");
    const pillBtns = {};
    const applyConclusion = (next) => {
      const curOv = state.overrides[row.no] || {};
      const baseRow = ((state.result && state.result.rows) || []).find((x) => x.no === row.no) || row;
      const patch = { conclusion: next };
      if (next === "符合" || next === "不适用") {
        patch.advice = "无";
      } else if (curOv.advice === "无") {
        patch.advice = (baseRow.advice && baseRow.advice !== "无") ? baseRow.advice : "";
      }
      sel.value = next;
      const nextMeta = CONCLUSION[next] || { tag: "gray", label: next || "—" };
      box.className = "item c-" + nextMeta.tag;
      if (tags.children && tags.children[0]) {
        tags.children[0].className = "tag " + nextMeta.tag;
        tags.children[0].textContent = nextMeta.label;
      }
      Object.keys(pillBtns).forEach((k) => {
        const pm = CONCLUSION[k] || { tag: "gray" };
        pillBtns[k].className = "verdict-pill" + (k === next ? (" on p-" + pm.tag) : "");
      });
      if (typeof ta2 !== "undefined" && patch.advice !== undefined) {
        ta2.value = patch.advice;
      }
      // 原位更新：同步「已改」「带复核」徽章与顶部统计/标签计数，保留当前展开卡片在视口内
      ensureEditedTag();
      syncReviewTag(next);
      setOverride(row.no, patch, true);
      if (typeof renderStats === "function") renderStats();
      if (typeof renderTabs === "function") renderTabs();
    };
    Object.keys(CONCLUSION).forEach((k) => {
      const pm = CONCLUSION[k] || { tag: "gray" };
      const pb = el("button", "verdict-pill" + (k === row.conclusion ? (" on p-" + pm.tag) : ""), k);
      pb.type = "button";
      pb.onclick = () => applyConclusion(k);
      pillBtns[k] = pb;
      segWrap.appendChild(pb);
    });
    sel.onchange = () => applyConclusion(sel.value);
    cLabel.appendChild(sel);
    cLabel.appendChild(segWrap);
    bd.appendChild(cLabel);

    bd.appendChild(el("div", "sublabel", "测试过程（写进报告的正文）"));
    const ta1 = el("textarea");
    ta1.rows = 4;
    ta1.value = row.process || "";
    ta1.oninput = () => { ensureEditedTag(); setOverride(row.no, { process: ta1.value }, true); };
    ta1.onpaste = (ev) => pasteScreenshots(ev, row.no, "processImages");
    bd.appendChild(ta1);

    bd.appendChild(el("div", "sublabel", "整改建议"));
    const ta2 = el("textarea");
    ta2.rows = 3;
    ta2.value = row.advice || "";
    ta2.oninput = () => { ensureEditedTag(); setOverride(row.no, { advice: ta2.value }, true); };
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
      if (file.size <= IMAGE_MAX && img.width > 0 && img.height > 0 && img.width * img.height <= 20000000) {
        const rawUrl = await new Promise((resolve, reject) => {
          const r = new FileReader(); r.onload = () => resolve(r.result); r.onerror = () => reject(Error("读取失败")); r.readAsDataURL(file);
        });
        const b64Part = String(rawUrl || "").split(",")[1] || "";
        if (b64Part.startsWith("iVBORw0KGgo") || b64Part.startsWith("/9j/")) return rawUrl;
      }
      const canvas = document.createElement("canvas");
      const initScale = Math.min(1, 2400 / Math.max(img.width, img.height), Math.sqrt(20000000 / Math.max(1, img.width * img.height)));
      for (let scale = initScale; ; scale *= 0.75) {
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
    if (state.busy) {
      toast("当前有任务正在执行，请稍候", true);
      return;
    }
    if (pendingUploads.has(viewGeneration)) { toast("截图处理中，请稍后复核或导出", true); return; }
    if (confirm && !state.review) return;
    const curTplId = currentTemplateId();
    const resTplId = (state.result && state.result.templateId) || "";
    if (!state.result || state.result.standard !== $("standard").value || state.result.platform !== $("platform").value || resTplId !== curTplId) {
      toast("平台、模板或判定口径已变更，请重新检测后再导出。", true);
      return;
    }
    const revision = reviewRevision;
    const runToken = {};
    state.busy = "export";
    state.busyToken = runToken;
    $("btnExport").disabled = true;
    $("exportStatus").textContent = "生成中…";
    try {
      const rows = effectiveRows().map((r) => confirm ? r : ({ no: r.no, conclusion: r.conclusion, process: r.process || "", advice: r.advice || "" }));
      const exportPayload = !confirm ? { reviewOnly: true, platform: $("platform").value, rows } : {
        platform: $("platform").value,
        standard: $("standard").value,
        productName: $("productName").value.trim(),
        appName: $("productName").value.trim(),
        info: Object.assign({ name: $("productName").value.trim() }, readInfoFields()),
        rows: rows,
      };
      if (curTplId) exportPayload.templateId = curTplId;
      if (confirm && state.artifact && $("includePkgAppendix") && $("includePkgAppendix").checked) {
        exportPayload.includePkgAppendix = true;
        exportPayload.artifact = state.artifact;
      }
      const res = await postJson("/export", exportPayload);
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
      cancelPendingSave();
      await flushSave("export");
      toast("报告与汇总表已生成");
    } catch (err) {
      if (revision !== reviewRevision) return;
      $("exportStatus").textContent = "失败：" + err.message;
      toast("导出失败：" + err.message, true);
    } finally {
      if (state.busyToken === runToken) {
        state.busy = "";
        state.busyToken = null;
        $("btnExport").disabled = false;
      }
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
          const targetOrigin = (window.location && window.location.origin && window.location.origin !== "null")
            ? window.location.origin
            : "*";
          window.parent.postMessage(
            { type: "pc-download", url: a.href, name: item.name },
            targetOrigin,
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
    if (typeof window !== "undefined" && window.location && ev.origin && ev.origin !== window.location.origin) {
      return;
    }
    const d = ev.data;
    if (!d || d.type !== "pc-download-done") return;
    if (d.ok) toast("已保存：" + (d.path || d.name));
    else if (d.cancelled) return;
    else toast("保存失败：" + (d.error || "未知原因"), true);
  });

  /* ── 初始化 ────────────────────────────────────────── */

  async function boot() {
    try {
      const health = await getJson("/health");
      if (!health || health.ok === false) {
        const envEl = $("env");
        if (envEl) {
          envEl.innerHTML = "";
          envEl.appendChild(el("span", "bad", "服务未就绪：" + ((health && health.error) || "健康检查失败")));
        }
      } else {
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
      applyProvider(sel.value, true);
      if (saved.apiKey) $("apiKey").value = saved.apiKey;
      if (saved.baseUrl) $("baseUrl").value = saved.baseUrl;
      else if (sel.value === "custom") $("baseUrl").value = "";
      if (saved.model) $("model").value = saved.model;
      else if (sel.value === "custom") $("model").value = "";
      $("baseUrl").onchange = saveModelSettings;
      $("baseUrl").oninput = () => { updateModelBadge(); scheduleModelSave(); };
      $("model").onchange = saveModelSettings;
      $("model").oninput = scheduleModelSave;
      $("apiKey").onchange = saveModelSettings;
      $("apiKey").oninput = () => { updateModelBadge(); scheduleModelSave(); };
      // 恢复上次的勾选，并让勾选本身也持久化
      if ($("useAi")) {
        $("useAi").checked = saved.useAi !== false;
        $("useAi").onchange = saveModelSettings;
      }
      $("betaUseAi").checked = Boolean(saved.betaUseAi);
      $("betaUseAi").onchange = saveModelSettings;
      if ($("probeLinks")) {
        $("probeLinks").checked = saved.probeLinks !== false;
        $("probeLinks").onchange = saveModelSettings;
      }
      if ($("includePkgAppendix")) {
        $("includePkgAppendix").checked = saved.includePkgAppendix !== false;
        $("includePkgAppendix").onchange = saveModelSettings;
      }
      saveModelSettings();

      const verEl = $("appVersion");
      if (verEl) verEl.textContent = health.version ? "v" + health.version : "";
      const envEl = $("env");
      if (envEl) {
        envEl.innerHTML = "";
        envEl.appendChild(el("span", "env-dot", ""));
        envEl.appendChild(el("span", null, "就绪 · Python " + (health.python || "")));
        const outNode = el("b", "env-out", String(health.outDir || ""));
        envEl.appendChild(outNode);
        if (typeof envEl.setAttribute === "function") {
          envEl.setAttribute("title", "Python " + (health.python || "") + " ｜ 导出目录：" + String(health.outDir || ""));
        }
      }
      }
    } catch (err) {
      const envEl = $("env");
      if (envEl) {
        envEl.innerHTML = "";
        envEl.appendChild(el("span", "bad", "服务未就绪：" + (err && err.message ? err.message : String(err))));
      }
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
    $("btnModels").onclick = fetchModels;
    $("btnBetaParse").onclick = betaParse;
    const syncBetaPickedLabel = (files) => {
      const arr = Array.from(files || []);
      const bHint = $("betaFileHint");
      const bDz = $("betaDrop") && $("betaDrop").querySelector ? $("betaDrop").querySelector(".pkg-dropzone") : null;
      if (bHint) {
        if (!arr.length) {
          bHint.textContent = "拖入 .apk / .ipa / .hap / .wxapkg 或点击选择";
        } else if (arr.length === 1) {
          const mb = (arr[0].size / (1024 * 1024));
          const sz = mb >= 1 ? mb.toFixed(1) + " MB" : Math.max(1, Math.round(arr[0].size / 1024)) + " KB";
          bHint.textContent = arr[0].name + "（" + sz + "）";
        } else {
          const totalBytes = arr.reduce((s, f) => s + (f.size || 0), 0);
          const mb = totalBytes / (1024 * 1024);
          const sz = mb >= 1 ? mb.toFixed(1) + " MB" : Math.max(1, Math.round(totalBytes / 1024)) + " KB";
          bHint.textContent = "已选 " + arr.length + " 个包（共 " + sz + "）";
        }
      }
      if (bDz && bDz.classList) bDz.classList.toggle("has-files", arr.length > 0);
      const inp = $("betaWxid");
      if (inp && !inp.value.trim()) {
        for (const f of arr) {
          const hint = ((f.webkitRelativePath || "") + "/" + (f.name || ""));
          const m = hint.match(/(?:^|[^A-Za-z0-9])(wx[0-9a-f]{16})(?=$|[^A-Za-z0-9])/i);
          if (m) {
            inp.value = m[1].toLowerCase();
            scheduleSave("form");
            break;
          }
        }
      }
    };
    if ($("betaFile")) {
      $("betaFile").addEventListener("change", (e) => {
        syncBetaPickedLabel((e.target && e.target.files) || []);
      });
    }
    const betaDz = $("betaDrop") && $("betaDrop").querySelector ? $("betaDrop").querySelector(".pkg-dropzone") : null;
    if (betaDz && typeof betaDz.addEventListener === "function") {
      ["dragover", "dragenter"].forEach((ev) =>
        betaDz.addEventListener(ev, (e) => { e.preventDefault(); betaDz.classList.add("over"); }));
      ["dragleave", "drop"].forEach((ev) =>
        betaDz.addEventListener(ev, (e) => { e.preventDefault(); betaDz.classList.remove("over"); }));
      betaDz.addEventListener("drop", (e) => {
        const files = e.dataTransfer && e.dataTransfer.files;
        if (!files || !files.length) return;
        try {
          if (typeof DataTransfer === "function" && $("betaFile")) {
            const dt = new DataTransfer();
            for (const f of Array.from(files)) dt.items.add(f);
            $("betaFile").files = dt.files;
          }
        } catch (err) { /* ignore read-only files in restricted runtimes */ }
        syncBetaPickedLabel(files);
      });
    }
    $("betaToggle").onchange = (e) => setBeta(e.target.checked);
    loadBeta();
    $("btnAnalyze").onclick = analyze;
    $("btnExport").onclick = () => doExport(Boolean(state.review));
    const drop = $("drop");
    drop.onclick = () => $("file").click();
    $("file").onchange = (e) => {
      const f = e.target.files && e.target.files[0];
      readFile(f);
      e.target.value = "";
    };
    ["dragover", "dragenter"].forEach((ev) =>
      drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) =>
      drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", (e) => {
      const f = e.dataTransfer.files && e.dataTransfer.files[0];
      readFile(f);
    });

    // 任意表单项变化 → 实时防抖写本地草稿 + 同步服务端项目
    ["projectName", "productName", "platform", "standard", "policyText",
     "i_svc", "i_sdk_url", "i_sdk", "betaWxid"].concat(INFO_FIELDS.map((f) => f.id)).forEach((id) => {
      const n = $(id);
      if (!n) return;
      n.addEventListener("input", () => scheduleSave("form"));
      n.addEventListener("change", () => scheduleSave("form"));
    });
    // 手动粘贴/修改政策正文时清理已失效的旧文件与超链接，防止跨政策污染
    const ptEl = $("policyText");
    if (ptEl) {
      ptEl.addEventListener("input", () => {
        markArtifactPolicyDirty();
        updatePolicyMeta();
        const val = ptEl.value.trim();
        if (!state.policy) return;
        if (!val || state.policy.fileBase64) {
          state.policy = null;
          if ($("fileName")) $("fileName").textContent = "";
          return;
        }
        const prev = (state.policy.text || "").trim();
        if (prev && Math.abs(val.length - prev.length) > Math.max(80, prev.length * 0.3)) {
          state.policy = null;
          if ($("fileName")) $("fileName").textContent = "";
        } else {
          state.policy.text = ptEl.value;
        }
      });
    }

    ["platform", "standard"].forEach((id) => {
      const n = $(id);
      if (!n) return;
      n.addEventListener("change", () => {
        if (id === "platform" && overridePlatform && catalogGroup(overridePlatform) !== catalogGroup($("platform").value)) {
          state.overrides = {};
          overridePlatform = $("platform").value;
        }
        if (state.result && !state.busy && (state.result.platform !== $("platform").value || state.result.standard !== $("standard").value)) {
          $("analyzeNote").textContent = "平台或判定口径已变更，请点击「开始检测」重新研判";
        }
      });
    });

    $("btn_fetch_sdk").onclick = async () => {
      const url = $("i_sdk_url").value.trim();
      if (!url) { toast("请先填第三方 SDK 清单的网址", true); return; }
      const gen = viewGeneration;
      $("btn_fetch_sdk").disabled = true;
      if (!state.busy) $("analyzeNote").textContent = "抓取清单中…";
      try {
        const res = await postJson("/fetch-url", { url }, 45000);
        if (gen !== viewGeneration) return;
        if (res.ok === false || !res.text) throw new Error(res.error || "网页里没有正文");
        $("i_sdk").value = $("i_sdk").value.trim()
          ? $("i_sdk").value.trim() + "\n" + res.text
          : res.text;
        toast("已抓取清单" + (res.title ? "「" + res.title + "」" : "") + "，" + res.chars + " 字，已填入下方");
        scheduleSave("sdk");
      } catch (err) {
        if (gen !== viewGeneration) return;
        toast("抓取失败：" + err.message, true);
      } finally {
        $("btn_fetch_sdk").disabled = false;
        if (!state.busy && $("analyzeNote").textContent === "抓取清单中…") {
          $("analyzeNote").textContent = "";
        }
      }
    };

    $("btnProjects").onclick = openDrawer;
    $("btnCloseDrawer").onclick = closeDrawer;
    $("mask").onclick = closeDrawer;
    $("btnNewProject").onclick = newProject;
    if ($("btnBatchMode")) {
      $("btnBatchMode").onclick = () => setBatchMode(!state.projBatchMode);
    }
    if ($("chkSelectAllProj")) {
      $("chkSelectAllProj").onchange = (e) => {
        const want = Boolean(e.target.checked);
        filteredProjects().forEach((p) => toggleProjSelected(p.id, want));
        renderProjectList();
      };
    }
    if ($("btnBatchDelete")) {
      $("btnBatchDelete").onclick = doBatchDeleteProjects;
    }
    if ($("btnBatchMoveToggle")) {
      $("btnBatchMoveToggle").onclick = () => {
        if (!state.projSelected.size) return;
        state.projMoveOpen = !state.projMoveOpen;
        if (state.projMoveOpen) populateMoveFolderSelect();
        syncBatchUi();
      };
    }
    if ($("btnCancelBatchMove")) {
      $("btnCancelBatchMove").onclick = () => {
        resetMovePanelState();
        syncBatchUi();
      };
    }
    if ($("btnMoveToday")) {
      $("btnMoveToday").onclick = () => {
        const d = $("pmoveDate");
        if (d) {
          d.value = todayDateKey();
          if (d.dataset) delete d.dataset.resetAuto;
        }
        if ($("pmoveHint")) $("pmoveHint").textContent = "将移至今天（" + todayDateKey() + "）";
      };
    }
    if ($("btnMoveAutoDate")) {
      $("btnMoveAutoDate").onclick = () => {
        const d = $("pmoveDate");
        if (d) {
          d.value = "";
          if (d.dataset) d.dataset.resetAuto = "1";
        }
        if ($("pmoveHint")) $("pmoveHint").textContent = "将恢复按各项目原更新时间自动归类";
      };
    }
    if ($("pmoveDate")) {
      $("pmoveDate").onchange = () => {
        const d = $("pmoveDate");
        if (d && d.dataset) delete d.dataset.resetAuto;
        if ($("pmoveHint")) {
          $("pmoveHint").textContent = d && d.value ? ("目标日期：" + d.value) : "可只改日期、只改分组或同时移动";
        }
      };
    }
    if ($("pmoveFolderSel")) {
      $("pmoveFolderSel").onchange = () => {
        const custom = $("pmoveFolderCustom");
        if (!custom) return;
        const isNew = $("pmoveFolderSel").value === "__new__";
        custom.classList.toggle("hidden", !isNew);
        if (isNew) custom.focus();
      };
    }
    if ($("btnConfirmBatchMove")) {
      $("btnConfirmBatchMove").onclick = doConfirmBatchMove;
    }
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (state.baseModalOpen) {
          closeBaseEditor();
          return;
        }
        if (state.tplItemEditorOpen) {
          closeTplItemEditor();
          return;
        }
        if (state.tplModalOpen) {
          closeTplModal();
          return;
        }
        if (state.projMoveOpen) {
          resetMovePanelState();
          syncBatchUi();
          return;
        }
        closeDrawer();
      }
    });
    window.addEventListener("beforeunload", flushOnUnload);
    window.addEventListener("pagehide", flushOnUnload);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden") flushOnUnload();
    });

    $("search").oninput = (e) => {
      state.keyword = e.target.value;
      syncSearchClear();
      renderItems();
    };
    const clearSearchBtn = $("btnClearSearch");
    if (clearSearchBtn) {
      clearSearchBtn.onclick = () => {
        const s = $("search");
        if (s) s.value = "";
        state.keyword = "";
        syncSearchClear();
        renderItems();
        if (s && typeof s.focus === "function") s.focus();
      };
    }
    const clearPolicyBtn = $("btnClearPolicy");
    if (clearPolicyBtn) {
      clearPolicyBtn.onclick = () => {
        const pt = $("policyText");
        if (pt) pt.value = "";
        state.policy = null;
        if ($("fileName")) $("fileName").textContent = "";
        markArtifactPolicyDirty();
        updatePolicyMeta();
        scheduleSave("form");
        if (pt && typeof pt.focus === "function") pt.focus();
      };
    }
    const toggleExpandBtn = $("btnToggleExpand");
    if (toggleExpandBtn) {
      toggleExpandBtn.onclick = () => {
        const rows = effectiveRows().filter(passFilter);
        if (!rows.length) return;
        const anyOpen = rows.some((r) => Boolean(state.expanded[r.no]));
        if (anyOpen) {
          rows.forEach((r) => { delete state.expanded[r.no]; });
        } else {
          const cap = Math.min(rows.length, 30);
          for (let i = 0; i < cap; i += 1) state.expanded[rows[i].no] = true;
          if (rows.length > 30) toast("已展开当前前 30 项（共 " + rows.length + " 项）");
        }
        renderItems();
      };
    }
    const btnCheckUpd = $("btnCheckUpdate");
    if (btnCheckUpd) btnCheckUpd.onclick = () => checkForUpdate(true);
    const updPill = $("updatePill");
    if (updPill) {
      updPill.onclick = () => {
        const b = $("updateBanner");
        if (b && b.classList && typeof b.classList.remove === "function") b.classList.remove("hidden");
        if (typeof window.scrollTo === "function") window.scrollTo({ top: 0, behavior: "smooth" });
      };
    }
    const btnCloseUpd = $("btnCloseUpdate");
    if (btnCloseUpd) {
      btnCloseUpd.onclick = () => {
        const b = $("updateBanner");
        if (b && b.classList && typeof b.classList.add === "function") b.classList.add("hidden");
      };
    }
    const btnDismissUpd = $("btnDismissUpdate");
    if (btnDismissUpd) {
      btnDismissUpd.onclick = () => {
        if (lastUpdateInfo && lastUpdateInfo.latestVersion) {
          lsSet(LS_DISMISSED_UPDATE, String(lastUpdateInfo.latestVersion).replace(/^[vV]/, ""));
        }
        const b = $("updateBanner");
        if (b && b.classList && typeof b.classList.add === "function") b.classList.add("hidden");
        toast("已忽略该版本提醒，点击顶部版本标签仍可查看");
      };
    }
    $("onlyEdited").onchange = (e) => { state.onlyEdited = e.target.checked; renderItems(); };
    bindTemplateStudio();
    await loadTemplatesList();
    updatePolicyMeta();
    syncSearchClear();
    await restoreLocalDraft();
    // 异步静默检查 GitHub 仓库新版本（带 6 小时本地缓存，绝不阻塞启动）
    checkForUpdate(false);
  }

  /* ── 自定义模板与检测项工作台 ─────────────────────── */

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result || ""));
      r.onerror = () => reject(new Error("读取文件失败"));
      r.readAsDataURL(file);
    });
  }

  function triggerTplDownload(query) {
    const url = API + "/templates/download?" + query;
    const a = document.createElement("a");
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener";
    if (document.body && document.body.appendChild) {
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } else {
      window.open(url, "_blank");
    }
  }

  function populateTemplateSelect() {
    const sel = $("templateId");
    if (!sel) return;
    const prev = sel.value || "";
    sel.innerHTML = "";
    const defOpt = el("option", null, "内置标准模板（跟随上方平台口径）");
    defOpt.value = "";
    sel.appendChild(defOpt);
    (state.templates || []).forEach((t) => {
      const flags = [];
      if (t.hasCustomDocx) flags.push("Word");
      if (t.hasCustomXlsx) flags.push("Excel");
      const label = t.name + "（" + (t.basePlatformLabel || t.basePlatform) + " · " + (t.enabledCount || t.itemCount || 0) + "项" + (flags.length ? " · 自定义" + flags.join("/") : "") + "）";
      const opt = el("option", null, label);
      opt.value = t.id;
      sel.appendChild(opt);
    });
    if (prev && (state.templates || []).some((t) => t.id === prev)) {
      sel.value = prev;
    } else {
      sel.value = "";
    }
  }

  const BUILTIN_PLAT_OPTIONS = [
    ["weixin", "微信服务号（97 项）", "微信服务号"],
    ["gzghao", "微信公众号（97 项）", "微信公众号"],
    ["zhifubao", "支付宝生活号（97 项）", "支付宝生活号"],
    ["miniapp", "微信小程序（182 项）", "微信小程序"],
    ["harmony", "鸿蒙元服务（182 项）", "鸿蒙元服务"],
    ["android", "Android 应用（184 项）", "Android 应用"],
    ["ios", "iOS 应用（184 项）", "iOS 应用"],
  ];

  function populatePlatformSelects() {
    const bases = Array.isArray(state.customBases) ? state.customBases : [];
    const fillOne = (id, withCount) => {
      const sel = $(id);
      if (!sel || typeof document.createElement !== "function") return;
      const prev = sel.value || "";
      sel.innerHTML = "";
      const ogBuilt = document.createElement("optgroup");
      ogBuilt.label = "内置标准平台";
      BUILTIN_PLAT_OPTIONS.forEach(([val, fullLbl, shortLbl]) => {
        const o = el("option", null, withCount ? fullLbl : shortLbl);
        o.value = val;
        ogBuilt.appendChild(o);
      });
      sel.appendChild(ogBuilt);
      if (bases.length) {
        const ogCustom = document.createElement("optgroup");
        ogCustom.label = "自定义基座";
        bases.forEach((b) => {
          const o = el("option", null, b.name + (withCount ? "（自定义基座）" : ""));
          o.value = b.id;
          ogCustom.appendChild(o);
        });
        sel.appendChild(ogCustom);
      }
      const hasPrev = BUILTIN_PLAT_OPTIONS.some(([v]) => v === prev) || bases.some((b) => b && b.id === prev);
      sel.value = hasPrev ? prev : "weixin";
    };
    fillOne("platform", true);
    fillOne("tplNewPlatform", true);
    fillOne("tplEditPlatform", false);
  }

  async function loadTemplatesList() {
    try {
      const res = await getJson("/templates");
      if (!res || res.ok === false) return;
      state.templates = Array.isArray(res.templates) ? res.templates : [];
      state.customBases = Array.isArray(res.bases) ? res.bases : [];
      state.builtinTemplates = Array.isArray(res.builtins) ? res.builtins : [];
      populatePlatformSelects();
      populateTemplateSelect();
      renderTplSidebar();
    } catch (err) {
      console.warn("[templates] load failed:", err);
    }
  }

  function setTplDirty(dirty) {
    state.tplDirty = Boolean(dirty);
    const b = $("tplDirtyBadge");
    if (b && b.classList) b.classList.toggle("hidden", !state.tplDirty);
  }

  function confirmDiscardTplDirty() {
    if (!state.tplDirty) return true;
    return typeof confirm === "function" ? confirm("当前自定义模板有未保存的修改，确定放弃吗？") : true;
  }

  function renderTplSidebar() {
    const list = $("tplList");
    if (list) {
      list.innerHTML = "";
      if (!(state.templates || []).length) {
        list.appendChild(el("p", "mini", "暂无自定义模板，点击上方按钮新建。"));
      } else {
        state.templates.forEach((t) => {
          const isOn = Boolean(state.tplActive && state.tplActive.id === t.id);
          const btn = el("button", "tpl-row" + (isOn ? " on" : ""));
          btn.type = "button";
          btn.appendChild(el("span", "tpl-row-name", t.name));
          const meta = el("span", "tpl-row-meta");
          meta.appendChild(el("span", "tag gray", t.basePlatformLabel || t.basePlatform));
          meta.appendChild(el("span", null, (t.enabledCount || 0) + "/" + (t.itemCount || 0) + "项"));
          if (t.hasCustomDocx) meta.appendChild(el("span", "tag ok", "Word"));
          if (t.hasCustomXlsx) meta.appendChild(el("span", "tag ok", "Excel"));
          btn.appendChild(meta);
          btn.onclick = () => selectCustomTemplate(t.id);
          list.appendChild(btn);
        });
      }
    }
    const baseList = $("tplBaseList");
    if (baseList) {
      baseList.innerHTML = "";
      if (!(state.customBases || []).length) {
        baseList.appendChild(el("p", "mini", "可自建如「Web网站」「车机应用」等新基座。"));
      } else {
        state.customBases.forEach((b) => {
          const row = el("div", "tpl-base-row");
          const info = el("div", "tpl-base-info");
          info.appendChild(el("strong", null, b.name));
          info.appendChild(el("span", null, (b.layoutStyle === "sns" ? "号类版式" : "应用版式") + " · " + (b.platformWord || b.name)));
          row.appendChild(info);
          const acts = el("div", "tpl-base-acts");
          const useBtn = el("button", "btn subtle sm", "建模板");
          useBtn.type = "button";
          useBtn.title = "以此基座创建自定义模板";
          useBtn.onclick = () => createCustomTemplate({ name: b.name + " 标准模板", basePlatform: b.id, initFrom: "builtin" });
          const editBtn = el("button", "btn ghost sm", "改");
          editBtn.type = "button";
          editBtn.title = "编辑基座";
          editBtn.onclick = () => openBaseEditor(b, "");
          const delBtn = el("button", "btn ghost sm danger", "删");
          delBtn.type = "button";
          delBtn.title = "删除基座";
          delBtn.onclick = () => deleteCustomBase(b);
          acts.appendChild(useBtn);
          acts.appendChild(editBtn);
          acts.appendChild(delBtn);
          row.appendChild(acts);
          baseList.appendChild(row);
        });
      }
    }
    const bl = $("tplBuiltinList");
    if (bl) {
      bl.innerHTML = "";
      (state.builtinTemplates || []).forEach((b) => {
        const row = el("div", "tpl-builtin-row");
        const info = el("div", "tpl-builtin-info");
        info.appendChild(el("strong", null, b.label));
        info.appendChild(el("span", null, b.itemCount + "项 · 含判据" + b.withChecksCount));
        row.appendChild(info);
        const acts = el("div", "tpl-builtin-acts");
        const dlBtn = el("button", "btn ghost sm", "Word");
        dlBtn.type = "button";
        dlBtn.title = "下载默认 Word 模板";
        dlBtn.onclick = () => triggerTplDownload("platform=" + encodeURIComponent(b.platform) + "&kind=docx");
        const cloneBtn = el("button", "btn subtle sm", "复制");
        cloneBtn.type = "button";
        cloneBtn.title = "以此为基础创建自定义模板";
        cloneBtn.onclick = () => createCustomTemplate({ name: b.label + " 自定义版", basePlatform: b.platform, initFrom: "builtin" });
        acts.appendChild(dlBtn);
        acts.appendChild(cloneBtn);
        row.appendChild(acts);
        bl.appendChild(row);
      });
    }
  }

  function renderTplWorkspace() {
    const empty = $("tplEmpty");
    const ws = $("tplWorkspace");
    const tpl = state.tplActive;
    if (!tpl) {
      if (empty) empty.classList.remove("hidden");
      if (ws) ws.classList.add("hidden");
      return;
    }
    if (empty) empty.classList.add("hidden");
    if (ws) ws.classList.remove("hidden");
    $("tplEditName").value = tpl.name || "";
    $("tplEditPlatform").value = tpl.basePlatform || "weixin";
    $("tplEditDesc").value = tpl.description || "";
    const pov = tpl.profileOverrides || {};
    $("tplAppType").value = pov.appType || "";
    $("tplPlatformWord").value = pov.platformWord || "";
    $("tplOverviewSuffix").value = pov.overviewSuffix || "";
    $("tplInfoHeading").value = pov.infoHeading || "";

    const dxSt = $("tplDocxStatus");
    if (dxSt) {
      dxSt.className = "tag " + (tpl.hasCustomDocx ? "ok" : "gray");
      dxSt.textContent = tpl.hasCustomDocx ? ("已自定义：" + (tpl.customDocxName || "report_template.docx")) : "使用内置默认模板";
    }
    if ($("btnResetTplDocx")) $("btnResetTplDocx").classList.toggle("hidden", !tpl.hasCustomDocx);

    const xlSt = $("tplXlsxStatus");
    if (xlSt) {
      xlSt.className = "tag " + (tpl.hasCustomXlsx ? "ok" : "gray");
      xlSt.textContent = tpl.hasCustomXlsx ? ("已自定义：" + (tpl.customXlsxName || "summary_template.xlsx")) : "使用内置默认模板";
    }
    if ($("btnResetTplXlsx")) $("btnResetTplXlsx").classList.toggle("hidden", !tpl.hasCustomXlsx);

    renderTplItems();
  }

  function renderTplItems() {
    const tpl = state.tplActive;
    const list = $("tplItemsList");
    const stat = $("tplItemsStat");
    if (!tpl || !list) return;
    const items = Array.isArray(tpl.items) ? tpl.items : [];
    const q = ($("tplSearch") ? $("tplSearch").value : "").trim().toLowerCase();
    const flt = $("tplFilter") ? $("tplFilter").value : "all";
    const enabledCount = items.filter((it) => it.enabled !== false).length;
    const checksCount = items.filter((it) => it.enabled !== false && Array.isArray(it.checks) && it.checks.length > 0).length;
    if (stat) {
      stat.textContent = "共 " + items.length + " 项 · 已启用 " + enabledCount + " 项 · 含自动判据 " + checksCount + " 项";
    }

    const visible = [];
    items.forEach((it, idx) => {
      if (flt === "enabled" && it.enabled === false) return;
      if (flt === "disabled" && it.enabled !== false) return;
      if (flt === "has_checks" && !(Array.isArray(it.checks) && it.checks.length > 0)) return;
      if (flt === "manual" && it.mode !== "manual") return;
      if (flt === "issue" && it.priority !== "问题项") return;
      if (flt === "suggest" && it.priority !== "建议项") return;
      if (q) {
        const hay = [it.no, it.title, it.section, it.group, it.requirement, it.standard].join(" ").toLowerCase();
        if (!hay.includes(q)) return;
      }
      visible.push({ it, idx });
    });

    list.innerHTML = "";
    if (!visible.length) {
      list.appendChild(el("p", "mini", "没有符合筛选条件的检测项。"));
      return;
    }
    visible.forEach(({ it, idx }) => {
      const row = el("div", "tpl-item-row" + (it.enabled === false ? " off" : ""));
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.className = "tpl-item-chk";
      chk.checked = it.enabled !== false;
      chk.title = "启用或停用该检测项";
      chk.onchange = () => {
        tpl.items[idx].enabled = Boolean(chk.checked);
        setTplDirty(true);
        renderTplItems();
      };
      row.appendChild(chk);

      const main = el("div", "tpl-item-main");
      const top = el("div", "tpl-item-top");
      top.appendChild(el("span", "tpl-item-no", it.no));
      top.appendChild(el("span", "tpl-item-title", it.title));
      main.appendChild(top);

      const tags = el("div", "tpl-item-tags");
      tags.appendChild(el("span", "tag " + (it.priority === "问题项" ? "bad" : "warn"), it.priority || "问题项"));
      tags.appendChild(el("span", "tag gray", it.category || "应用功能设计"));
      const mLabel = it.mode === "manual" ? "人工实测" : (it.mode === "hybrid" ? "混合判定" : "自动判定");
      tags.appendChild(el("span", "tag " + (it.mode === "manual" ? "gray" : "ok"), mLabel));
      const cLen = Array.isArray(it.checks) ? it.checks.length : 0;
      tags.appendChild(el("span", "tag " + (cLen ? "ok" : "warn"), cLen ? ("判据 " + cLen) : "无判据"));
      main.appendChild(tags);
      if (it.requirement) main.appendChild(el("div", "tpl-item-req", it.requirement));
      row.appendChild(main);

      const acts = el("div", "tpl-item-acts");
      const editBtn = el("button", "btn subtle sm", "编辑");
      editBtn.type = "button";
      editBtn.onclick = () => openTplItemEditor(idx);
      const upBtn = el("button", "btn ghost sm", "↑");
      upBtn.type = "button";
      upBtn.disabled = idx === 0;
      upBtn.onclick = () => {
        if (idx <= 0) return;
        const arr = tpl.items;
        const tmp = arr[idx - 1]; arr[idx - 1] = arr[idx]; arr[idx] = tmp;
        setTplDirty(true);
        renderTplItems();
      };
      const dnBtn = el("button", "btn ghost sm", "↓");
      dnBtn.type = "button";
      dnBtn.disabled = idx === items.length - 1;
      dnBtn.onclick = () => {
        if (idx >= items.length - 1) return;
        const arr = tpl.items;
        const tmp = arr[idx + 1]; arr[idx + 1] = arr[idx]; arr[idx] = tmp;
        setTplDirty(true);
        renderTplItems();
      };
      const dupBtn = el("button", "btn ghost sm", "复制");
      dupBtn.type = "button";
      dupBtn.onclick = () => {
        const copy = JSON.parse(JSON.stringify(it));
        copy.no = it.no + "_copy";
        tpl.items.splice(idx + 1, 0, copy);
        setTplDirty(true);
        renderTplItems();
        openTplItemEditor(idx + 1);
      };
      const delBtn = el("button", "btn ghost sm danger", "删");
      delBtn.type = "button";
      delBtn.onclick = () => {
        if (items.length <= 1) { toast("至少需要保留 1 个检测项", true); return; }
        tpl.items.splice(idx, 1);
        setTplDirty(true);
        renderTplItems();
      };
      acts.appendChild(editBtn);
      acts.appendChild(upBtn);
      acts.appendChild(dnBtn);
      acts.appendChild(dupBtn);
      acts.appendChild(delBtn);
      row.appendChild(acts);
      list.appendChild(row);
    });
  }

  function renderIeChecks() {
    const wrap = $("ieChecksList");
    if (!wrap) return;
    wrap.innerHTML = "";
    const checks = state.tplIeChecks || [];
    if (!checks.length) {
      wrap.appendChild(el("p", "mini", "暂无自动判据。未配置判据的策略项会标为「规则库缺口」，或改为人工实测模式。"));
      return;
    }
    checks.forEach((chk, i) => {
      const row = el("div", "tpl-check-row");
      const typeSel = document.createElement("select");
      [["kw_any", "包含任一词 (kw_any)"], ["kw_all", "包含全部词 (kw_all)"],
       ["kw_none", "不得出现词 (kw_none)"], ["section", "章节标题包含 (section)"],
       ["regex", "正则匹配 (regex)"]].forEach(([val, lbl]) => {
        const o = el("option", null, lbl);
        o.value = val;
        if (val === (chk.type || "kw_any")) o.selected = true;
        typeSel.appendChild(o);
      });
      const valInp = document.createElement("input");
      valInp.placeholder = chk.type === "regex" ? "正则表达式" : "关键词（逗号分隔）";
      valInp.value = chk.type === "regex" ? (chk.regex || "") : (Array.isArray(chk.keywords) ? chk.keywords.join(", ") : "");
      const hintInp = document.createElement("input");
      hintInp.placeholder = "缺失时提示（如：未说明收集目的）";
      hintInp.value = chk.hint || "";
      const rmBtn = el("button", "btn ghost sm danger", "移除");
      rmBtn.type = "button";
      rmBtn.onclick = () => {
        state.tplIeChecks.splice(i, 1);
        renderIeChecks();
      };
      typeSel.onchange = () => {
        chk.type = typeSel.value;
        valInp.placeholder = chk.type === "regex" ? "正则表达式" : "关键词（逗号分隔）";
      };
      valInp.oninput = () => {
        if (chk.type === "regex") {
          chk.regex = valInp.value;
          chk.keywords = [];
        } else {
          chk.keywords = valInp.value.split(/[,，;\n；]+/).map((s) => s.trim()).filter(Boolean);
          chk.regex = "";
        }
      };
      hintInp.oninput = () => { chk.hint = hintInp.value; };
      row.appendChild(typeSel);
      row.appendChild(valInp);
      row.appendChild(hintInp);
      row.appendChild(rmBtn);
      wrap.appendChild(row);
    });
  }

  function openTplItemEditor(idx) {
    const tpl = state.tplActive;
    if (!tpl) return;
    state.tplEditingIdx = idx;
    const isNew = idx < 0;
    const it = isNew ? {
      no: "", title: "", section: "", group: "", classification: "",
      priority: "问题项", category: "隐私政策文本", source: "政策文本", mode: "policy",
      enabled: true, capture: false, requirement: "", standard: "",
      advice: "", topic: [], pass_note: "", fail_note: "", checks: [], lenient: null,
    } : JSON.parse(JSON.stringify(tpl.items[idx]));

    $("tplIeTitle").textContent = isNew ? "新增检测项" : ("编辑检测项：" + it.no);
    $("ieNo").value = it.no || "";
    $("ieTitle").value = it.title || "";
    $("ieSection").value = it.section || "";
    $("ieGroup").value = it.group || "";
    $("ieClassification").value = it.classification || "";
    $("iePriority").value = it.priority || "问题项";
    $("ieCategory").value = it.category || "隐私政策文本";
    $("ieSource").value = it.source || "政策文本";
    $("ieMode").value = it.mode || "policy";
    $("ieEnabled").checked = it.enabled !== false;
    $("ieCapture").checked = Boolean(it.capture);
    $("ieRequirement").value = it.requirement || "";
    $("ieStandard").value = it.standard || "";
    $("ieAdvice").value = it.advice || "";
    $("ieTopic").value = Array.isArray(it.topic) ? it.topic.join(", ") : "";
    $("iePassNote").value = it.pass_note || "";
    $("ieFailNote").value = it.fail_note || "";
    $("ieLenientJson").value = it.lenient ? JSON.stringify(it.lenient, null, 2) : "";
    state.tplIeChecks = Array.isArray(it.checks) ? it.checks.map((c) => Object.assign({}, c)) : [];
    renderIeChecks();
    state.tplItemEditorOpen = true;
    $("tplItemOverlay").classList.remove("hidden");
  }

  function closeTplItemEditor() {
    state.tplItemEditorOpen = false;
    $("tplItemOverlay").classList.add("hidden");
    state.tplEditingIdx = -1;
  }

  function applyTplItemEditor() {
    const tpl = state.tplActive;
    if (!tpl) return;
    const no = $("ieNo").value.trim();
    const title = $("ieTitle").value.trim();
    if (!no || !title) {
      toast("编号与检测内容/标题为必填项", true);
      return;
    }
    const idx = state.tplEditingIdx;
    const isEnabled = Boolean($("ieEnabled").checked);
    if (isEnabled && tpl.items.some((x, i) => i !== idx && x.enabled !== false && x.no === no)) {
      toast("已存在相同编号的启用检测项：" + no, true);
      return;
    }
    let lenientObj = null;
    const rawLen = $("ieLenientJson").value.trim();
    if (rawLen) {
      try { lenientObj = JSON.parse(rawLen); }
      catch (err) { toast("宽松档 JSON 格式错误：" + err.message, true); return; }
    }
    const checks = (state.tplIeChecks || []).filter((c) => (
      c.type === "regex" ? Boolean((c.regex || "").trim()) : (Array.isArray(c.keywords) && c.keywords.length > 0)
    ));
    const item = {
      no,
      title,
      section: $("ieSection").value.trim(),
      group: $("ieGroup").value.trim(),
      classification: $("ieClassification").value.trim(),
      priority: $("iePriority").value,
      category: $("ieCategory").value,
      source: $("ieSource").value,
      mode: $("ieMode").value,
      enabled: isEnabled,
      capture: Boolean($("ieCapture").checked),
      requirement: $("ieRequirement").value.trim(),
      standard: $("ieStandard").value.trim(),
      advice: $("ieAdvice").value.trim(),
      advice_pass: "无",
      topic: $("ieTopic").value.split(/[,，;\n；]+/).map((s) => s.trim()).filter(Boolean),
      pass_note: $("iePassNote").value.trim(),
      fail_note: $("ieFailNote").value.trim(),
      checks,
      lenient: lenientObj,
    };
    if (idx < 0) tpl.items.push(item);
    else tpl.items[idx] = item;
    setTplDirty(true);
    closeTplItemEditor();
    renderTplItems();
    toast("已更新检测项「" + no + "」，记得点击「保存模板」落盘");
  }

  async function selectCustomTemplate(id) {
    if (!id) return;
    if (state.tplActive && state.tplActive.id === id) return;
    if (!confirmDiscardTplDirty()) return;
    try {
      const res = await getJson("/templates?id=" + encodeURIComponent(id));
      if (!res || !res.ok || !res.template) throw new Error((res && res.error) || "读取模板失败");
      state.tplActive = res.template;
      setTplDirty(false);
      renderTplSidebar();
      renderTplWorkspace();
    } catch (err) {
      toast("加载模板失败：" + err.message, true);
    }
  }

  async function createCustomTemplate(opts) {
    if (!confirmDiscardTplDirty()) return;
    try {
      const res = await postJson("/templates/save", {
        name: (opts.name || "").trim(),
        basePlatform: opts.basePlatform || $("platform").value || "weixin",
        initFrom: opts.initFrom || "builtin",
        cloneFromId: opts.cloneFromId || "",
      });
      if (!res || !res.ok || !res.template) throw new Error((res && res.error) || "创建失败");
      state.tplActive = res.template;
      setTplDirty(false);
      $("tplCreateBox").classList.add("hidden");
      await loadTemplatesList();
      renderTplWorkspace();
      toast("已创建自定义模板「" + res.template.name + "」");
    } catch (err) {
      toast("创建模板失败：" + err.message, true);
    }
  }

  async function saveActiveTemplate() {
    const tpl = state.tplActive;
    if (!tpl) return;
    const payload = {
      id: tpl.id,
      name: $("tplEditName").value.trim(),
      description: $("tplEditDesc").value.trim(),
      basePlatform: $("tplEditPlatform").value,
      profileOverrides: {
        appType: $("tplAppType").value.trim(),
        platformWord: $("tplPlatformWord").value.trim(),
        overviewSuffix: $("tplOverviewSuffix").value.trim(),
        infoHeading: $("tplInfoHeading").value.trim(),
      },
      items: tpl.items,
    };
    try {
      const res = await postJson("/templates/save", payload);
      if (!res || !res.ok || !res.template) throw new Error((res && res.error) || "保存失败");
      state.tplActive = res.template;
      setTplDirty(false);
      await loadTemplatesList();
      renderTplWorkspace();
      toast("模板已保存");
    } catch (err) {
      toast("保存模板失败：" + err.message, true);
    }
  }

  async function uploadTplFile(kind, file, syncItems) {
    const tpl = state.tplActive;
    if (!tpl || !file) return;
    try {
      const b64 = await readFileAsBase64(file);
      const res = await postJson("/templates/upload-file", {
        id: tpl.id,
        kind,
        fileName: file.name,
        fileBase64: b64,
        syncItems: Boolean(syncItems),
        mergeRules: true,
        previewOnly: kind === "items",
      }, 120000);
      if (!res || !res.ok) throw new Error((res && res.error) || "上传失败");
      if (kind === "items") {
        tpl.items = res.items || [];
        setTplDirty(true);
        renderTplItems();
        const st = res.stats || {};
        toast("已导入 " + (st.total || tpl.items.length) + " 项（继承判据 " + (st.inheritedRules || 0) + " 项），请点击「保存模板」生效");
      } else {
        state.tplActive = res.template;
        if (syncItems) setTplDirty(false);
        await loadTemplatesList();
        renderTplWorkspace();
        const st = res.importStats;
        toast("已替换模板文件「" + file.name + "」" + (st ? ("，提取 " + st.total + " 项检测项（继承规则 " + st.inheritedRules + " 项）") : ""));
      }
    } catch (err) {
      toast("上传失败：" + err.message, true);
    }
  }

  async function openTplModal() {
    state.tplModalOpen = true;
    $("tplModal").classList.remove("hidden");
    await loadTemplatesList();
    const curId = currentTemplateId();
    if (curId && (state.templates || []).some((t) => t.id === curId)) {
      await selectCustomTemplate(curId);
    } else if (!state.tplActive && (state.templates || []).length) {
      await selectCustomTemplate(state.templates[0].id);
    } else {
      renderTplWorkspace();
    }
  }

  function defaultInfoRowsText(layoutStyle) {
    if (layoutStyle === "sns") {
      return ["名称:name", "类型:type", "微信号:wechat_id", "原始ID:raw_id", "认证主题:cert_subject", "账号类型:account_type"].join("\n");
    }
    return ["软件名称:name", "类型:type", "包名:package_name", "软件大小:app_size", "软件版本:version", "签名信息:signature"].join("\n");
  }

  function openBaseEditor(base, selectTarget) {
    const isEdit = Boolean(base && base.id);
    state.baseEditingId = isEdit ? base.id : "";
    state.baseSelectTarget = selectTarget || "";
    $("tplBaseTitle").textContent = isEdit ? ("编辑自定义基座：" + base.name) : "新建自定义基座";
    $("baseName").value = isEdit ? (base.name || "") : "";
    $("baseShort").value = isEdit ? (base.shortLabel || "") : "";
    $("baseAppType").value = isEdit ? (base.appType || "") : "";
    $("basePlatformWord").value = isEdit ? (base.platformWord || "") : "";
    const layout = isEdit ? (base.layoutStyle || "app") : "app";
    $("baseLayoutStyle").value = layout;
    $("baseDefaultRulePlatform").value = isEdit ? (base.defaultRulePlatform || "android") : "android";
    $("baseInfoHeading").value = isEdit ? (base.infoHeading || "") : "";
    $("baseInfoRows").value = (isEdit && Array.isArray(base.infoRows) && base.infoRows.length)
      ? base.infoRows.map((r) => (r[0] || "") + ":" + (r[1] || "name")).join("\n")
      : defaultInfoRowsText(layout);
    $("basePoliciesExtra").value = (isEdit && Array.isArray(base.policiesExtra)) ? base.policiesExtra.join("\n") : "";
    $("baseDesc").value = isEdit ? (base.description || "") : "";
    state.baseModalOpen = true;
    $("tplBaseOverlay").classList.remove("hidden");
    $("baseName").focus();
  }

  function closeBaseEditor() {
    state.baseModalOpen = false;
    state.baseEditingId = "";
    state.baseSelectTarget = "";
    if ($("tplBaseOverlay")) $("tplBaseOverlay").classList.add("hidden");
  }

  async function saveCustomBase() {
    const name = $("baseName").value.trim();
    if (!name) {
      toast("请填写基座名称", true);
      return;
    }
    const payload = {
      id: state.baseEditingId || "",
      name,
      shortLabel: $("baseShort").value.trim(),
      appType: $("baseAppType").value.trim(),
      platformWord: $("basePlatformWord").value.trim(),
      overviewSuffix: $("basePlatformWord").value.trim(),
      layoutStyle: $("baseLayoutStyle").value,
      defaultRulePlatform: $("baseDefaultRulePlatform").value,
      infoHeading: $("baseInfoHeading").value.trim(),
      infoRows: $("baseInfoRows").value,
      policiesExtra: $("basePoliciesExtra").value,
      description: $("baseDesc").value.trim(),
    };
    const targetSel = state.baseSelectTarget;
    try {
      const res = await postJson("/templates/base-save", payload);
      if (!res || !res.ok || !res.base) throw new Error((res && res.error) || "保存基座失败");
      await loadTemplatesList();
      if (targetSel && $(targetSel)) {
        $(targetSel).value = res.base.id;
        if (targetSel === "tplEditPlatform" && state.tplActive) {
          state.tplActive.basePlatform = res.base.id;
          setTplDirty(true);
        }
      }
      closeBaseEditor();
      toast("已保存自定义基座「" + res.base.name + "」");
    } catch (err) {
      toast("保存基座失败：" + err.message, true);
    }
  }

  async function deleteCustomBase(base) {
    if (!base || !base.id) return;
    if (!confirm("删除自定义基座「" + base.name + "」？已引用该基座的模板会回退至默认版式。")) return;
    try {
      const res = await postJson("/templates/base-delete", { id: base.id });
      if (!res || res.ok === false) throw new Error((res && res.error) || "删除基座失败");
      await loadTemplatesList();
      renderTplWorkspace();
      toast("已删除自定义基座");
    } catch (err) {
      toast("删除基座失败：" + err.message, true);
    }
  }

  function closeTplModal() {
    if (!confirmDiscardTplDirty()) return;
    closeBaseEditor();
    closeTplItemEditor();
    state.tplModalOpen = false;
    $("tplModal").classList.add("hidden");
  }

  function bindTemplateStudio() {
    const openBtns = [$("btnTopTemplates"), $("btnManageTemplates")].filter(Boolean);
    openBtns.forEach((b) => { b.onclick = openTplModal; });
    if ($("btnCloseTplModal")) $("btnCloseTplModal").onclick = closeTplModal;
    if ($("tplModal")) {
      $("tplModal").addEventListener("click", (e) => {
        if (e.target === $("tplModal")) closeTplModal();
      });
    }
    if ($("templateId")) {
      $("templateId").onchange = () => {
        const tid = currentTemplateId();
        const found = (state.templates || []).find((t) => t.id === tid);
        if (found && $("platform") && found.basePlatform) {
          $("platform").value = normalizePlatformUi(found.basePlatform);
        }
        if (overrideTemplateId !== tid) {
          state.overrides = {};
          overrideTemplateId = tid;
        }
        if (state.result && !state.busy && ((state.result.templateId || "") !== tid)) {
          $("analyzeNote").textContent = "检测模板已变更，请点击「开始检测」重新研判";
        }
        scheduleSave("form");
      };
    }
    if ($("btnNewTplToggle")) {
      $("btnNewTplToggle").onclick = () => {
        const box = $("tplCreateBox");
        if (!box) return;
        $("tplNewPlatform").value = $("platform").value || "weixin";
        box.classList.toggle("hidden");
        if (!box.classList.contains("hidden")) $("tplNewName").focus();
      };
    }
    if ($("btnCancelNewTpl")) $("btnCancelNewTpl").onclick = () => $("tplCreateBox").classList.add("hidden");
    if ($("btnConfirmNewTpl")) {
      $("btnConfirmNewTpl").onclick = () => createCustomTemplate({
        name: $("tplNewName").value,
        basePlatform: $("tplNewPlatform").value,
        initFrom: $("tplNewInit").value,
      });
    }
    if ($("btnEmptyCreateTpl")) {
      $("btnEmptyCreateTpl").onclick = () => {
        const plat = $("platform").value || "weixin";
        createCustomTemplate({ name: platformMeta(plat).label + " 自定义模板", basePlatform: plat, initFrom: "builtin" });
      };
    }
    ["tplEditName", "tplEditPlatform", "tplEditDesc", "tplAppType", "tplPlatformWord", "tplOverviewSuffix", "tplInfoHeading"].forEach((id) => {
      const n = $(id);
      if (n) n.addEventListener("input", () => setTplDirty(true));
      if (n) n.addEventListener("change", () => setTplDirty(true));
    });
    if ($("btnSaveTpl")) $("btnSaveTpl").onclick = saveActiveTemplate;
    if ($("btnUseTpl")) {
      $("btnUseTpl").onclick = () => {
        if (!state.tplActive) return;
        if (state.tplDirty) {
          toast("请先点击「保存模板」再设为当前模板", true);
          return;
        }
        const sel = $("templateId");
        if (sel) sel.value = state.tplActive.id;
        if ($("platform") && state.tplActive.basePlatform) {
          $("platform").value = normalizePlatformUi(state.tplActive.basePlatform);
        }
        state.overrides = {};
        overrideTemplateId = state.tplActive.id;
        scheduleSave("form");
        closeTplModal();
        toast("已切换为模板「" + state.tplActive.name + "」");
      };
    }
    if ($("btnExportTplJson")) {
      $("btnExportTplJson").onclick = () => {
        if (!state.tplActive) return;
        triggerTplDownload("id=" + encodeURIComponent(state.tplActive.id) + "&kind=json");
      };
    }
    if ($("btnCloneTpl")) {
      $("btnCloneTpl").onclick = () => {
        if (!state.tplActive) return;
        createCustomTemplate({
          name: state.tplActive.name + " 副本",
          basePlatform: state.tplActive.basePlatform,
          initFrom: "clone",
          cloneFromId: state.tplActive.id,
        });
      };
    }
    if ($("btnDeleteTpl")) {
      $("btnDeleteTpl").onclick = async () => {
        if (!state.tplActive) return;
        if (!confirm("删除自定义模板「" + state.tplActive.name + "」？该操作不可恢复。")) return;
        try {
          const delId = state.tplActive.id;
          const res = await postJson("/templates/delete", { id: delId });
          if (!res || res.ok === false) throw new Error((res && res.error) || "删除失败");
          state.tplActive = null;
          setTplDirty(false);
          if (currentTemplateId() === delId && $("templateId")) $("templateId").value = "";
          await loadTemplatesList();
          renderTplWorkspace();
          toast("已删除自定义模板");
        } catch (err) {
          toast("删除失败：" + err.message, true);
        }
      };
    }
    if ($("btnUploadTplDocx")) $("btnUploadTplDocx").onclick = () => $("tplDocxInput").click();
    if ($("tplDocxInput")) $("tplDocxInput").onchange = (e) => { uploadTplFile("docx", e.target.files && e.target.files[0], false); e.target.value = ""; };
    if ($("btnUploadTplDocxSync")) $("btnUploadTplDocxSync").onclick = () => $("tplDocxSyncInput").click();
    if ($("tplDocxSyncInput")) $("tplDocxSyncInput").onchange = (e) => { uploadTplFile("docx", e.target.files && e.target.files[0], true); e.target.value = ""; };
    if ($("btnDownloadTplDocx")) $("btnDownloadTplDocx").onclick = () => { if (state.tplActive) triggerTplDownload("id=" + encodeURIComponent(state.tplActive.id) + "&kind=docx"); };
    if ($("btnResetTplDocx")) {
      $("btnResetTplDocx").onclick = async () => {
        if (!state.tplActive) return;
        const res = await postJson("/templates/reset-file", { id: state.tplActive.id, kind: "docx" });
        if (res && res.ok) { state.tplActive = res.template; await loadTemplatesList(); renderTplWorkspace(); toast("已恢复内置默认 Word 模板"); }
      };
    }
    if ($("btnUploadTplXlsx")) $("btnUploadTplXlsx").onclick = () => $("tplXlsxInput").click();
    if ($("tplXlsxInput")) $("tplXlsxInput").onchange = (e) => { uploadTplFile("xlsx", e.target.files && e.target.files[0], false); e.target.value = ""; };
    if ($("btnDownloadTplXlsx")) $("btnDownloadTplXlsx").onclick = () => { if (state.tplActive) triggerTplDownload("id=" + encodeURIComponent(state.tplActive.id) + "&kind=xlsx"); };
    if ($("btnResetTplXlsx")) {
      $("btnResetTplXlsx").onclick = async () => {
        if (!state.tplActive) return;
        const res = await postJson("/templates/reset-file", { id: state.tplActive.id, kind: "xlsx" });
        if (res && res.ok) { state.tplActive = res.template; await loadTemplatesList(); renderTplWorkspace(); toast("已恢复内置默认 Excel 模板"); }
      };
    }
    if ($("btnImportTplItems")) $("btnImportTplItems").onclick = () => $("tplImportItemsInput").click();
    if ($("tplImportItemsInput")) $("tplImportItemsInput").onchange = (e) => { uploadTplFile("items", e.target.files && e.target.files[0], false); e.target.value = ""; };
    if ($("tplSearch")) $("tplSearch").oninput = renderTplItems;
    if ($("tplFilter")) $("tplFilter").onchange = renderTplItems;
    if ($("btnAddTplItem")) $("btnAddTplItem").onclick = () => openTplItemEditor(-1);
    if ($("btnCloseTplIe")) $("btnCloseTplIe").onclick = closeTplItemEditor;
    if ($("btnCancelTplIe")) $("btnCancelTplIe").onclick = closeTplItemEditor;
    if ($("btnSaveTplIe")) $("btnSaveTplIe").onclick = applyTplItemEditor;
    if ($("btnAddIeCheck")) {
      $("btnAddIeCheck").onclick = () => {
        state.tplIeChecks.push({ type: "kw_any", keywords: [], regex: "", weight: 1.0, hint: "" });
        renderIeChecks();
      };
    }
    if ($("btnNewBase")) $("btnNewBase").onclick = () => openBaseEditor(null, "tplNewPlatform");
    if ($("btnQuickNewBase")) $("btnQuickNewBase").onclick = () => openBaseEditor(null, "tplEditPlatform");
    if ($("btnCloseBaseOverlay")) $("btnCloseBaseOverlay").onclick = closeBaseEditor;
    if ($("btnCancelBase")) $("btnCancelBase").onclick = closeBaseEditor;
    if ($("btnSaveBase")) $("btnSaveBase").onclick = saveCustomBase;
    if ($("baseLayoutStyle")) {
      $("baseLayoutStyle").onchange = () => {
        if (!state.baseEditingId && $("baseInfoRows")) {
          $("baseInfoRows").value = defaultInfoRowsText($("baseLayoutStyle").value);
        }
      };
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
