/**
 * 隐私合规检测工作台 —— Client 半（浏览器）。
 *
 * 一个全屏面板（main slot，key = "dsh-privacy-compliance"）加一个侧边栏入口。
 * 面板分五步走，和实际工作流一致：填 Key → 导政策 → 跑分析 → 逐项复核 → 导出。
 *
 * 两个刻意的设计选择：
 *   1. **待人工清单单独置顶**。用户明确说过"抓包和软件测试仍然是我本人来"，
 *      所以哪些项光看政策文本判不了、必须他去实测，是这一屏的第二重要的信息
 *      （第一重要是"到底有几项不符合"）。不藏在筛选里。
 *   2. **结论可改**。AI 和规则引擎都会错，最终报告是给人署名的。每一行都能
 *      改结论、改测试过程、改整改建议，改动会跟着导出一起走，并标记为非自动。
 */
window.__ModuleLoader__.load({
  id: "dsh-privacy-compliance",
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

    const React = require("react");
    const h = React.createElement;
    const { useState, useEffect, useMemo, useRef, useCallback } = React;

    const API = "/api/dsh-privacy-compliance";
    const PANEL_ID = "dsh-privacy-compliance";
    const PANEL_ORDER = 50; // plugins 0 / schedule 10 / taskboard 20 / agents 30 / mcp-connector 40

    /**
     * 面板占满中间栏后，要回对话面板必须走 layout 服务的 selectPanel(null)
     * （layout 由 ui-layout 提供，apply(ctx) 里取一次存下来给 React 树用）。
     * 取不到时退化为 no-op —— 没有 layout 的宿主不该因此崩掉。
     */
    let layoutService = null;

    function backToConversation() {
      try {
        layoutService?.selectPanel?.(null);
      } catch (err) {
        console.error("[dsh-privacy-compliance] selectPanel(null) failed:", err);
      }
    }

    const LS_KEY = "dsh-privacy-compliance.settings";

    /**
     * 下载导出文件必须走「fetch → blob → createObjectURL → desktop.save」，
     * 这是 DSH 桌面壳官方 file-actions 插件（BrowserFileActions.save）的同款路径：
     * - dsh-app 协议的原始链接点 <a download> 会被壳的协议门禁打 403（下载请求不带
     *   renderer 标记头），Chromium 默认下载落盘 0 字节 —— 这正是「导出文件空白」的根因；
     * - desktop.save 只接受 http/https/blob/data URL，所以 blob URL 是必需品；
     * - 浏览器（非桌面壳）环境退化为官方同款 anchor+blob 点击。
     */
    async function triggerDownload(url, name, kind, setExported, setError) {
      const desktop = globalThis.dshDesktop && globalThis.dshDesktop.fileActions;
      let blob = null;
      try {
        const res = await fetch(url, { referrerPolicy: "no-referrer" });
        if (!res.ok) throw new Error("HTTP " + res.status);
        blob = await res.blob();
      } catch (err) {
        console.error("[dsh-privacy-compliance] fetch for download failed:", err);
      }
      if (desktop && blob) {
        const objectUrl = URL.createObjectURL(blob);
        try {
          const result = await desktop.save({
            url: objectUrl,
            mode: "download",
            name: name,
            mediaType: blob.type || undefined,
          });
          const status = result && result.status;
          if (status === "saved" && result.path) {
            setExported((prev) =>
              prev ? { ...prev, [kind]: { ...prev[kind], savedTo: result.path } } : prev,
            );
          } else if (status === "cancelled") {
            return; // 用户在保存对话框点了取消
          } else if (status === "requested") {
            setExported((prev) =>
              prev ? { ...prev, [kind]: { ...prev[kind], savedTo: "已开始下载" } } : prev,
            );
          }
          return;
        } catch (err) {
          console.error("[dsh-privacy-compliance] desktop.save failed:", err);
          // 落到下面的浏览器回退
        } finally {
          URL.revokeObjectURL(objectUrl);
        }
      }
      if (blob) {
        const objectUrl = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = objectUrl;
        anchor.download = name;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(objectUrl), 30000);
        return;
      }
      // fetch 都失败的兜底：原始链接（浏览器环境有效，桌面壳会 403）
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = name;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setError("下载链路异常（fetch 失败），已回退原始链接；若仍为空文件，请直接从报告路径打开文件。");
    }

    const DEFAULT_SETTINGS = {
      apiKey: "",
      model: "deepseek-chat",
      platform: "weixin",
      projectRoot: "",
      python: "",
      productName: "",
      appName: "",
      useAi: true,
      // 判定口径：strict = 正式报告口径（要求表述完整准确、前后一致）
      //           lenient = 只报「完全没提」和「自相矛盾」，放行「提了但不够细」
      standard: "strict",
      info: {},
    };

    // 平台口径：label 是下拉框文案，type 是「类型 / 账号类型」的占位词，
    // fields 决定检测信息表额外露出的输入框（微信号 / 原始ID 只有公众号体系才有）。
    const PLATFORM_META = {
      weixin:   { label: "微信服务号", type: "服务号", fields: ["wechat_id", "raw_id"] },
      gzghao:   { label: "微信公众号", type: "公众号", fields: ["wechat_id", "raw_id"] },
      zhifubao: { label: "支付宝生活号", type: "生活号", fields: [] },
      miniapp:  { label: "微信小程序", type: "小程序", fields: [] },
      harmony:  { label: "鸿蒙元服务", type: "元服务", fields: [] },
      app:      { label: "移动应用（APP）", type: "APP", fields: [] },
    };
    const PLATFORM_LABEL = {};
    Object.keys(PLATFORM_META).forEach((k) => {
      PLATFORM_LABEL[k] = PLATFORM_META[k].label;
    });
    const platformMeta = (id) => PLATFORM_META[id] || PLATFORM_META.weixin;

    // 判定口径。两档共用同一套 97 项检测清单，差别只在"什么算不符合"：
    //   strict  = 正式报告口径：政策没写、写得含糊、或前后不一致都算问题（与你交付的报告逐项一致）
    //   lenient = 只报硬伤：这件事政策里完全没提，或者提了但自相矛盾；"提了但不够细"放行
    // 功能可用性类（政策能否打开、入口是否固定）不属于文本精度问题，两档都报。
    const STANDARD_META = {
      strict: { label: "严格（正式报告口径）", hint: "政策没写、写得含糊、前后不一致都算问题" },
      lenient: { label: "宽松（只报硬伤）", hint: "只报完全没提和自相矛盾，提了但不够细放行" },
    };

    const CONCLUSION_META = {
      不符合: { color: "var(--dsw-alias-state-error-primary)", tag: "不合" },
      符合: { color: "var(--dsw-alias-state-success-primary)", tag: "符合" },
      待核实: { color: "var(--dsw-alias-state-warn-primary)", tag: "待核" },
      不适用: { color: "var(--dsw-alias-label-secondary)", tag: "不适用" },
    };

    // 筛选 tab 的 key → 行里的 conclusion 中文值。
    // 少了这层映射，"不符合/待核实/符合" 三个 tab 点了永远是空列表（key 与中文值恒不等）。
    const FILTER_CONCLUSION = { nonconform: "不符合", pending: "待核实", conform: "符合", na: "不适用" };

    /* ───────────────────── 本地设置存取 ───────────────────── */

    function loadSettings() {
      try {
        const raw = window.localStorage.getItem(LS_KEY);
        if (!raw) return { ...DEFAULT_SETTINGS };
        return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
      } catch {
        return { ...DEFAULT_SETTINGS };
      }
    }

    function saveSettings(s) {
      try {
        window.localStorage.setItem(LS_KEY, JSON.stringify(s));
      } catch {}
    }

    async function postJson(path, body) {
      const resp = await window.fetch(API + path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body || {}),
      });
      const text = await resp.text();
      let data;
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        throw new Error("后端返回的不是 JSON（HTTP " + resp.status + "）：" + text.slice(0, 300));
      }
      if (!resp.ok && data.ok !== false) {
        return { ok: false, error: data.error || "HTTP " + resp.status, detail: text.slice(0, 500) };
      }
      return data;
    }

    /* ───────────────────── 样式 ───────────────────── */

    const CSS = `
/* main 插槽的宿主是 .centerCol（display:flex; flex-direction:column; overflow:hidden，
 * 但**没有** position 属性）。因此这里绝不能用 position:absolute; inset:0 —— 那样
 * 定位基准会一路向上找到 .JmCSvq_frame（position:relative），也就是包含侧边栏的整个
 * 三栏框架，面板会盖住左侧图标列表，用户就点不回对话面板了。
 * 按官方面板（agents 的 .page）的写法：作为 flex 子项撑满、内部自己滚动。 */
.pc-root {
  flex: 1 1 auto; min-height: 0; min-width: 0; height: 100%; box-sizing: border-box;
  overflow: auto;
  background: var(--dsw-alias-bg-base);
  color: var(--dsw-alias-label-primary);
  font-size: 13px; line-height: 1.6;
}
.pc-wrap { max-width: 1180px; margin: 0 auto; padding: 22px 26px 80px; }
.pc-top { display: flex; align-items: flex-start; gap: 12px; }
.pc-top .pc-h1 { flex: 1 1 auto; min-width: 0; }
.pc-top .pc-btn { flex: none; margin-top: 2px; }
.pc-h1 { font-size: 20px; font-weight: 650; margin: 0 0 4px; letter-spacing: .2px; }
.pc-sub { color: var(--dsw-alias-label-secondary); font-size: 12.5px; margin-bottom: 18px; }
.pc-card {
  background: var(--dsw-alias-bg-layer-1);
  border: 1px solid var(--dsw-alias-border-l1);
  border-radius: 10px; padding: 16px 18px; margin-bottom: 14px;
}
.pc-card-h { display:flex; align-items:center; gap:9px; margin-bottom: 12px; }
.pc-step {
  flex: none; width: 20px; height: 20px; border-radius: 50%;
  background: var(--dsw-alias-brand-primary); color: #fff;
  font-size: 11.5px; font-weight: 700; display:flex;
  align-items:center; justify-content:center;
}
.pc-card-t { font-weight: 620; font-size: 14px; }
.pc-card-note { color: var(--dsw-alias-label-secondary); font-size: 12px; margin-left:auto; }
.pc-row { display:flex; gap: 12px; flex-wrap: wrap; align-items:flex-end; }
.pc-field { display:flex; flex-direction:column; gap:5px; flex: 1 1 210px; min-width: 0; }
.pc-field.grow { flex: 1 1 100%; }
.pc-field > label { font-size: 11.5px; color: var(--dsw-alias-label-secondary); font-weight: 550; }
.pc-in, .pc-ta, .pc-sel {
  width: 100%; box-sizing: border-box;
  background: var(--dsw-alias-bg-layer-2);
  color: var(--dsw-alias-label-primary);
  border: 1px solid var(--dsw-alias-border-l1);
  border-radius: 7px; padding: 7px 10px; font-size: 12.5px;
  font-family: inherit; outline: none;
}
.pc-in:focus, .pc-ta:focus, .pc-sel:focus { border-color: var(--dsw-alias-brand-primary); }
.pc-ta { min-height: 132px; resize: vertical; line-height: 1.65; font-size: 12px; }
.pc-btn {
  border: 1px solid var(--dsw-alias-border-l1);
  background: var(--dsw-alias-bg-layer-2);
  color: var(--dsw-alias-label-primary);
  border-radius: 7px; padding: 8px 16px; font-size: 12.5px;
  cursor: pointer; font-weight: 560; font-family: inherit;
  transition: opacity .12s ease, background .12s ease;
}
.pc-btn:hover:not(:disabled) { background: var(--dsw-alias-bg-layer-1); border-color: var(--dsw-alias-border-l2); }
.pc-btn:disabled { opacity: .45; cursor: not-allowed; }
.pc-btn.primary {
  background: var(--dsw-alias-brand-primary); border-color: transparent; color: #fff;
}
.pc-btn.primary:hover:not(:disabled) { opacity: .88; background: var(--dsw-alias-brand-primary); }
.pc-btn.sm { padding: 5px 11px; font-size: 11.5px; }
.pc-stats { display:flex; gap: 10px; flex-wrap: wrap; margin-bottom: 4px; }
.pc-stat {
  flex: 1 1 118px; background: var(--dsw-alias-bg-layer-2);
  border: 1px solid var(--dsw-alias-border-l1);
  border-radius: 9px; padding: 11px 13px;
}
.pc-stat-n { font-size: 22px; font-weight: 680; line-height: 1.25; font-variant-numeric: tabular-nums; }
.pc-stat-l { font-size: 11.5px; color: var(--dsw-alias-label-secondary); margin-top: 2px; }
.pc-alert {
  border-radius: 9px; padding: 12px 15px; margin-bottom: 14px;
  border: 1px solid var(--dsw-alias-border-l1);
  background: var(--dsw-alias-bg-layer-1);
}
.pc-alert.warn { border-color: var(--dsw-alias-state-warn-primary); }
.pc-alert.err { border-color: var(--dsw-alias-state-error-primary); }
.pc-alert-h { font-weight: 620; margin-bottom: 7px; display:flex; align-items:center; gap: 8px; }
.pc-tabs { display:flex; gap: 6px; flex-wrap: wrap; margin: 14px 0 10px; }
.pc-tab {
  padding: 5px 12px; border-radius: 999px; font-size: 12px; cursor: pointer;
  border: 1px solid var(--dsw-alias-border-l1);
  background: transparent; color: var(--dsw-alias-label-secondary);
  font-family: inherit;
}
.pc-tab.on {
  background: var(--dsw-alias-brand-primary); border-color: transparent; color: #fff;
  font-weight: 600;
}
.pc-list { border: 1px solid var(--dsw-alias-border-l1); border-radius: 10px; overflow: hidden; }
.pc-sec {
  padding: 8px 14px; font-size: 12px; font-weight: 640;
  background: var(--dsw-alias-bg-layer-2);
  color: var(--dsw-alias-label-secondary);
  border-top: 1px solid var(--dsw-alias-border-l1);
}
.pc-sec:first-child { border-top: none; }
.pc-item { border-top: 1px solid var(--dsw-alias-border-l1); }
.pc-item-hd {
  display:flex; align-items:flex-start; gap: 10px;
  padding: 9px 14px; cursor: pointer;
}
.pc-item-hd:hover { background: var(--dsw-alias-bg-layer-1); }
.pc-dot { flex:none; width:7px; height:7px; border-radius:50%; margin-top: 7px; }
.pc-no {
  flex:none; font-variant-numeric: tabular-nums; font-size: 11.5px;
  color: var(--dsw-alias-label-secondary); min-width: 54px; padding-top: 1px;
}
.pc-title { flex: 1; font-size: 12.5px; min-width: 0; }
.pc-badges { display:flex; gap: 5px; flex:none; align-items:center; flex-wrap: wrap; justify-content:flex-end; }
.pc-badge {
  font-size: 10.5px; padding: 1.5px 7px; border-radius: 999px;
  border: 1px solid var(--dsw-alias-border-l1);
  color: var(--dsw-alias-label-secondary); white-space: nowrap;
}
.pc-badge.solid { color: #fff; border-color: transparent; font-weight: 600; }
.pc-badge.manual {
  color: var(--dsw-alias-state-warn-primary);
  border-color: var(--dsw-alias-state-warn-primary);
}
.pc-badge.loose {
  color: var(--dsw-alias-state-idle-primary);
  border-color: var(--dsw-alias-border-l2);
  border-style: dashed;
}
.pc-body { padding: 2px 14px 15px 78px; }
.pc-kv { margin-bottom: 9px; }
.pc-kv > .k { font-size: 11px; color: var(--dsw-alias-label-secondary); margin-bottom: 2px; font-weight: 600; }
.pc-kv > .v { font-size: 12px; white-space: pre-wrap; word-break: break-word; }
.pc-edit { display:flex; gap: 10px; flex-wrap: wrap; margin-top: 11px; }
.pc-edit .pc-field { flex: 1 1 260px; }
.pc-mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
}
.pc-muted { color: var(--dsw-alias-label-secondary); }
.pc-flex { display:flex; gap: 10px; flex-wrap: wrap; align-items:center; }
.pc-sep { height:1px; background: var(--dsw-alias-border-l1); margin: 14px 0; }
.pc-spin {
  display:inline-block; width: 11px; height: 11px; border-radius: 50%;
  border: 2px solid var(--dsw-alias-border-l2);
  border-top-color: var(--dsw-alias-brand-primary);
  animation: pc-spin .7s linear infinite; margin-right: 7px;
  vertical-align: -1px;
}
@keyframes pc-spin { to { transform: rotate(360deg); } }
.pc-empty { padding: 34px 16px; text-align:center; color: var(--dsw-alias-label-secondary); font-size: 12.5px; }
.pc-err { white-space: pre-wrap; font-size: 11.5px; font-family: ui-monospace, Menlo, monospace; color: var(--dsw-alias-state-error-primary); }
.pc-num { font-variant-numeric: tabular-nums; }
.pc-checks { font-size: 12px; line-height: 1.85; }
`;

    function installStyles() {
      if (document.querySelector('style[data-plugin="dsh-privacy-compliance"]') !== null) return () => {};
      const style = document.createElement("style");
      style.dataset.plugin = "dsh-privacy-compliance";
      style.textContent = CSS;
      document.head.append(style);
      return () => style.remove();
    }

    /* ───────────────────── 小组件 ───────────────────── */

    function Field(props) {
      return h(
        "div",
        { className: "pc-field" + (props.grow ? " grow" : "") },
        h("label", null, props.label),
        props.children,
        props.hint ? h("div", { className: "pc-muted", style: { fontSize: 10.5 } }, props.hint) : null,
      );
    }

    function Stat(props) {
      return h(
        "div",
        { className: "pc-stat" },
        h("div", { className: "pc-stat-n", style: props.color ? { color: props.color } : null }, props.value),
        h("div", { className: "pc-stat-l" }, props.label),
      );
    }

    function Card(props) {
      return h(
        "div",
        { className: "pc-card" },
        h(
          "div",
          { className: "pc-card-h" },
          props.step ? h("div", { className: "pc-step" }, props.step) : null,
          h("div", { className: "pc-card-t" }, props.title),
          props.note ? h("div", { className: "pc-card-note" }, props.note) : null,
        ),
        props.children,
      );
    }

    /* ───────────────────── 主面板 ───────────────────── */

    function Panel() {
      const [settings, setSettings] = useState(loadSettings);
      const [policyText, setPolicyText] = useState("");
      const [fileName, setFileName] = useState("");
      const [fileBase64, setFileBase64] = useState("");
      const [busy, setBusy] = useState("");
      const [error, setError] = useState(null);
      const [result, setResult] = useState(null);
      const [exported, setExported] = useState(null);
      const [probe, setProbe] = useState(null);
      const [filter, setFilter] = useState("all");
      const [expanded, setExpanded] = useState({});
      const [overrides, setOverrides] = useState({});
      const [showAdvanced, setShowAdvanced] = useState(false);
      const fileInput = useRef(null);

      const patch = useCallback((next) => {
        setSettings((prev) => {
          const merged = { ...prev, ...next };
          saveSettings(merged);
          return merged;
        });
      }, []);

      // 2.1「检测信息」表格的字段（类型/微信号/原始ID/认证主题/账号类型）
      const patchInfo = useCallback((next) => {
        setSettings((prev) => {
          const merged = { ...prev, info: { ...(prev.info || {}), ...next } };
          saveSettings(merged);
          return merged;
        });
      }, []);

      // 打开面板时做一次环境体检：模板缺失/Python 不对时当场说清楚，
      // 而不是等用户点了"开始检测"再报一个看不懂的栈。
      useEffect(() => {
        let alive = true;
        setBusy("probe");
        postJson("/probe", {
          projectRoot: settings.projectRoot,
          python: settings.python,
        })
          .then((res) => {
            if (alive) setProbe(res);
          })
          .catch((err) => {
            if (alive) setProbe({ ok: false, error: String(err.message || err) });
          })
          .finally(() => {
            if (alive) setBusy("");
          });
        return () => {
          alive = false;
        };
        // 只在挂载时跑一次；路径改了由用户手动点"重新体检"
        // eslint-disable-next-line react-hooks/exhaustive-deps
      }, []);

      const runProbe = async () => {
        setBusy("probe");
        setError(null);
        try {
          const res = await postJson("/probe", {
            projectRoot: settings.projectRoot,
            python: settings.python,
          });
          setProbe(res);
          if (res.ok === false) setError(res.error || "环境检查失败");
        } catch (err) {
          setProbe({ ok: false, error: String(err.message || err) });
        } finally {
          setBusy("");
        }
      };

      const onPickFile = (ev) => {
        const file = ev.target.files && ev.target.files[0];
        if (!file) return;
        setFileName(file.name);
        const reader = new window.FileReader();
        reader.onload = () => {
          const text = String(reader.result || "");
          const base64 = text.includes(",") ? text.slice(text.indexOf(",") + 1) : text;
          setFileBase64(base64);
          if (/\.(txt|md)$/i.test(file.name)) {
            setPolicyText(new window.TextDecoder("utf-8").decode(
              Uint8Array.from(window.atob(base64), (c) => c.charCodeAt(0)),
            ));
          }
        };
        reader.readAsDataURL(file);
      };

      const canAnalyze =
        (policyText.trim().length > 0 || fileBase64.length > 0) && busy !== "analyze";

      const runAnalyze = async () => {
        setBusy("analyze");
        setError(null);
        setExported(null);
        setOverrides({});
        try {
          const payload = {
            platform: settings.platform,
            standard: settings.standard,
            useAi: settings.useAi && Boolean(settings.apiKey.trim()),
            apiKey: settings.apiKey.trim(),
            model: settings.model,
            name: settings.productName || fileName || "隐私政策",
            projectRoot: settings.projectRoot,
            python: settings.python,
          };
          if (fileBase64) {
            payload.fileBase64 = fileBase64;
            payload.fileName = fileName;
          } else {
            payload.text = policyText;
          }
          const res = await postJson("/analyze", payload);
          if (res.ok === false) {
            setError((res.error || "分析失败") + (res.detail ? "\n\n" + res.detail : ""));
          } else {
            setResult(res);
            setFilter("nonconform");
          }
        } catch (err) {
          setError(String(err.message || err));
        } finally {
          setBusy("");
        }
      };

      const rows = result && result.rows ? result.rows : [];

      // 把本地的复核改动合并回行上；导出的就是这份合并后的结果
      const effectiveRows = useMemo(() => {
        if (!rows.length) return [];
        return rows.map((row) => {
          const ov = overrides[row.no];
          if (!ov) return row;
          return { ...row, ...ov, auto: false };
        });
      }, [rows, overrides]);

      const stats = useMemo(() => {
        if (!effectiveRows.length) return result ? result.stats : null;
        const out = {
          total: effectiveRows.length,
          conform: 0,
          nonconform: 0,
          pending: 0,
          issue: 0,
          suggest: 0,
          by_category: {},
        };
        for (const r of effectiveRows) {
          const cat = r.category || "其他";
          if (!out.by_category[cat]) {
            out.by_category[cat] = { total: 0, conform: 0, nonconform: 0, issue: 0, suggest: 0 };
          }
          out.by_category[cat].total += 1;
          if (r.conclusion === "不符合") {
            out.nonconform += 1;
            out.by_category[cat].nonconform += 1;
            if (r.priority === "问题项") out.issue += 1;
            else out.suggest += 1;
            if (r.priority === "问题项") out.by_category[cat].issue += 1;
            else out.by_category[cat].suggest += 1;
          } else if (r.conclusion === "待核实") {
            out.pending += 1;
          } else {
            out.conform += 1;
            out.by_category[cat].conform += 1;
          }
        }
        return out;
      }, [effectiveRows, result]);

      const needsManual = useMemo(() => {
        const map = {};
        for (const w of (result && result.worklist) || []) {
          if (w.needed) map[w.no] = w;
        }
        return map;
      }, [result]);

      const visibleRows = useMemo(() => {
        if (filter === "all") return effectiveRows;
        if (filter === "manual") return effectiveRows.filter((r) => needsManual[r.no]);
        // 筛选 tab 的 key 是 nonconform/pending/conform，而行里的 conclusion 是中文
        // 「不符合/待核实/符合」。这里必须先映射，直接拿 key 去比 conclusion 会恒不成立，
        // 点这几个 tab 就一片空白。
        const want = FILTER_CONCLUSION[filter];
        if (!want) return effectiveRows;
        return effectiveRows.filter((r) => r.conclusion === want);
      }, [effectiveRows, filter, needsManual]);

      const grouped = useMemo(() => {
        const out = [];
        let cur = null;
        for (const r of visibleRows) {
          const key = r.section || "未分组";
          if (!cur || cur.section !== key) {
            cur = { section: key, rows: [] };
            out.push(cur);
          }
          cur.rows.push(r);
        }
        return out;
      }, [visibleRows]);

      const setConcl = (no, conclusion) => {
        setOverrides((prev) => ({
          ...prev,
          [no]: { ...(prev[no] || {}), conclusion },
        }));
      };
      const setProcess = (no, process) => {
        setOverrides((prev) => ({ ...prev, [no]: { ...(prev[no] || {}), process } }));
      };
      const setAdvice = (no, advice) => {
        setOverrides((prev) => ({ ...prev, [no]: { ...(prev[no] || {}), advice } }));
      };

      const runExport = async () => {
        if (!result) return;
        setBusy("export");
        setError(null);
        try {
          const info = { ...(settings.info || {}) };
          if (settings.productName) info.name = settings.productName;
          const res = await postJson("/export", {
            platform: settings.platform,
            productName: settings.productName || result.policy?.name || "检测对象",
            appName: settings.appName || "",
            rows: effectiveRows,
            info,
            // 导出要沿用这一轮实际用的档位（result.standard 是服务端回执的权威值），
            // 否则用户改了顶部下拉但没重新分析时，文件名会和内容对不上。
            standard: (result && result.standard) || settings.standard,
            stamp: new Date().toISOString().slice(0, 10).replace(/-/g, ""),
            outDir: "",
            projectRoot: settings.projectRoot,
            python: settings.python,
          });
          if (res.ok === false) {
            setError((res.error || "导出失败") + (res.detail ? "\n\n" + res.detail : ""));
          } else {
            setExported(res);
          }
        } catch (err) {
          setError(String(err.message || err));
        } finally {
          setBusy("");
        }
      };

      const counts = useMemo(() => {
        const base = { all: effectiveRows.length, nonconform: 0, pending: 0, conform: 0, na: 0, manual: 0 };
        for (const r of effectiveRows) {
          if (r.conclusion === "不符合") base.nonconform += 1;
          else if (r.conclusion === "待核实") base.pending += 1;
          else if (r.conclusion === "不适用") base.na += 1;
          else base.conform += 1;
          if (needsManual[r.no]) base.manual += 1;
        }
        return base;
      }, [effectiveRows, needsManual]);

      /* ——— 渲染 ——— */

      const probeBad = probe && probe.ok === false;
      const missingTemplate =
        probe && Array.isArray(probe.checks) && probe.checks.some((c) => !c.ok);

      return h(
        "div",
        { className: "pc-root" },
        h(
          "div",
          { className: "pc-wrap" },

          h(
            "div",
            { className: "pc-top" },
            h("div", { className: "pc-h1" }, "隐私合规检测工作台"),
            // 面板占满中间栏时，侧栏行是唯一退路；给一个显式返回按钮，
            // 走 layout 服务的 selectPanel(null)，与点侧栏其它行等价。
            h(
              "button",
              { className: "pc-btn sm", onClick: backToConversation, title: "回到 AI 对话面板" },
              "← 返回对话",
            ),
          ),
          h(
            "div",
            { className: "pc-sub" },
            "导入隐私政策 → 自动研判 97 项 → 逐项复核 → 导出与模板一致的 Word 报告和 Excel 汇总表。需要实测或抓包的项会单独标出来，由你本人完成。",
          ),

          // 环境异常
          probeBad || missingTemplate
            ? h(
                "div",
                { className: "pc-alert err" },
                h("div", { className: "pc-alert-h" }, "后端环境有问题"),
                h("div", { className: "pc-err" }, probe?.error || "部分检查未通过，见下方清单"),
                Array.isArray(probe?.checks)
                  ? h(
                      "div",
                      { className: "pc-checks", style: { marginTop: 8 } },
                      probe.checks.map((c, i) =>
                        h(
                          "div",
                          { key: i, style: c.ok ? null : { color: "var(--dsw-alias-state-error-primary)" } },
                          (c.ok ? "✓ " : "✗ ") + c.name +
                            (c.ok ? "" : c.path && c.path !== "true" ? " — " + c.path : ""),
                        ),
                      ),
                    )
                  : null,
                h(
                  "div",
                  { className: "pc-flex", style: { marginTop: 10 } },
                  h("button", { className: "pc-btn sm", onClick: runProbe, disabled: busy === "probe" },
                    busy === "probe" ? "检查中…" : "重新体检"),
                ),
              )
            : null,

          // ① 接口配置
          h(
            Card,
            { step: "1", title: "接口配置", note: "Key 只存在你自己的浏览器里" },
            h(
              "div",
              { className: "pc-row" },
              h(
                Field,
                { label: "DeepSeek API Key", grow: false },
                h("input", {
                  className: "pc-in",
                  type: "password",
                  placeholder: "sk-...（留空则只用本地关键词规则，不开 AI 研判）",
                  value: settings.apiKey,
                  onChange: (e) => patch({ apiKey: e.target.value }),
                  spellCheck: false,
                }),
              ),
              h(
                Field,
                { label: "模型" },
                h("input", {
                  className: "pc-in",
                  value: settings.model,
                  onChange: (e) => patch({ model: e.target.value }),
                  spellCheck: false,
                }),
              ),
              h(
                Field,
                { label: "平台口径" },
                h(
                  "select",
                  {
                    className: "pc-sel",
                    value: settings.platform,
                    onChange: (e) => {
                      patch({ platform: e.target.value });
                      setResult(null);
                      setExported(null);
                      setOverrides({});
                    },
                  },
                  Object.keys(PLATFORM_LABEL).map((k) =>
                    h("option", { key: k, value: k }, PLATFORM_LABEL[k]),
                  ),
                ),
              ),
              h(
                Field,
                { label: "判定标准" },
                h(
                  "select",
                  {
                    className: "pc-sel",
                    value: settings.standard,
                    onChange: (e) => {
                      patch({ standard: e.target.value });
                      // 档位会改变判定结果，旧结果和旧复核改动都不再对应同一套口径，直接作废
                      setResult(null);
                      setExported(null);
                      setOverrides({});
                    },
                  },
                  Object.keys(STANDARD_META).map((k) =>
                    h("option", { key: k, value: k }, STANDARD_META[k].label),
                  ),
                ),
              ),
              h(
                Field,
                { label: "AI 语义研判", grow: false },
                h(
                  "label",
                  { className: "pc-flex", style: { fontSize: 12, paddingTop: 6, cursor: "pointer" } },
                  h("input", {
                    type: "checkbox",
                    checked: settings.useAi,
                    onChange: (e) => patch({ useAi: e.target.checked }),
                  }),
                  h("span", null, settings.useAi ? "开启（更准，会调用 API）" : "关闭（只跑本地规则）"),
                ),
              ),
            ),
            h(
              "div",
              { className: "pc-flex", style: { marginTop: 12 } },
              h(
                "button",
                {
                  className: "pc-btn sm",
                  onClick: () => setShowAdvanced((v) => !v),
                },
                showAdvanced ? "收起高级设置" : "高级设置（路径）",
              ),
              probe?.ok
                ? h(
                    "span",
                    { className: "pc-muted", style: { fontSize: 11.5 } },
                    "规则库：" +
                      Object.entries(probe.platforms || {})
                        .map(([k, v]) => `${k} ${v.with_checks}/${v.rules}`)
                        .join(" · "),
                  )
                : null,
            ),
            showAdvanced
              ? h(
                  "div",
                  { style: { marginTop: 12 } },
                  h(
                    "div",
                    { className: "pc-row" },
                    h(
                      Field,
                      { label: "项目目录（privacy-compliance-tool）", grow: true },
                      h("input", {
                        className: "pc-in",
                        value: settings.projectRoot,
                        onChange: (e) => patch({ projectRoot: e.target.value }),
                        spellCheck: false,
                      }),
                    ),
                  ),
                  h(
                    "div",
                    { className: "pc-row", style: { marginTop: 10 } },
                    h(
                      Field,
                      { label: "Python 解释器", grow: true },
                      h("input", {
                        className: "pc-in",
                        value: settings.python,
                        onChange: (e) => patch({ python: e.target.value }),
                        spellCheck: false,
                      }),
                    ),
                  ),
                )
              : null,
          ),

          // ② 导入政策
          h(
            Card,
            { step: "2", title: "导入隐私政策", note: "支持 docx / pdf / txt / md，也可直接粘贴正文" },
            h(
              "div",
              { className: "pc-row" },
              h(
                Field,
                { label: "检测对象名称（出现在报告封面与文件名）", grow: false },
                h("input", {
                  className: "pc-in",
                  placeholder: "如：XX银行信用卡服务号",
                  value: settings.productName,
                  onChange: (e) => patch({ productName: e.target.value }),
                }),
              ),
              h(
                Field,
                { label: "应用类型（可留空）", grow: false },
                h("input", {
                  className: "pc-in",
                  placeholder: "如：微信服务号 / 支付宝生活号",
                  value: settings.appName,
                  onChange: (e) => patch({ appName: e.target.value }),
                }),
              ),
              h(
                "div",
                { className: "pc-field", style: { flex: "0 0 auto" } },
                h("label", null, " "),
                h(
                  "button",
                  { className: "pc-btn", onClick: () => fileInput.current && fileInput.current.click() },
                  fileName ? "已选：" + fileName : "选择政策文件…",
                ),
                h("input", {
                  ref: fileInput,
                  type: "file",
                  accept: ".docx,.pdf,.txt,.md",
                  style: { display: "none" },
                  onChange: onPickFile,
                }),
              ),
              fileName
                ? h(
                    "div",
                    { className: "pc-field", style: { flex: "0 0 auto" } },
                    h("label", null, " "),
                    h(
                      "button",
                      {
                        className: "pc-btn sm",
                        onClick: () => {
                          setFileName("");
                          setFileBase64("");
                        },
                      },
                      "清除",
                    ),
                  )
                : null,
            ),
            fileBase64
              ? h(
                  "div",
                  { className: "pc-muted", style: { marginTop: 10, fontSize: 11.5 } },
                  "将按文件解析：" + fileName + "（" + Math.round(fileBase64.length * 0.75 / 1024) + " KB）",
                )
              : h(
                  "div",
                  { style: { marginTop: 12 } },
                  h(
                    Field,
                    { label: "或粘贴隐私政策全文", grow: true },
                    h("textarea", {
                      className: "pc-ta",
                      placeholder: "把隐私政策正文粘贴到这里……",
                      value: policyText,
                      onChange: (e) => setPolicyText(e.target.value),
                      spellCheck: false,
                    }),
                  ),
                  policyText
                    ? h(
                        "div",
                        { className: "pc-muted", style: { fontSize: 11.5, marginTop: 4 } },
                        "已输入 " + policyText.trim().length + " 字",
                      )
                    : null,
                ),
            // 2.1「检测信息」表要填的账号信息。真实报告里这 6 项是逐个查号查出来的，
            // 不填的话报告里就是占位符，所以在这里让用户一次填齐。
            h(
              "details",
              { className: "pc-adv", style: { marginTop: 12 } },
              h("summary", null, "检测信息（报告 2.1 表格，可稍后补填）"),
              h(
                "div",
                { className: "pc-row", style: { marginTop: 10 } },
                h(
                  Field,
                  { label: "类型", grow: false },
                  h("input", {
                    className: "pc-in",
                    placeholder: platformMeta(settings.platform).type,
                    value: (settings.info||{}).type || "",
                    onChange: (e) => patchInfo({ type: e.target.value }),
                  }),
                ),
                platformMeta(settings.platform).fields.indexOf("wechat_id") >= 0
                  ? h(
                      Field,
                      { label: "微信号", grow: false },
                      h("input", {
                        className: "pc-in",
                        placeholder: "如：gh_xxxxx 或自定义号",
                        value: (settings.info||{}).wechat_id || "",
                        onChange: (e) => patchInfo({ wechat_id: e.target.value }),
                      }),
                    )
                  : null,
                platformMeta(settings.platform).fields.indexOf("wechat_id") >= 0
                  ? h(
                      Field,
                      { label: "原始ID", grow: false },
                      h("input", {
                        className: "pc-in",
                        placeholder: "如：gh_xxxxxxxxxxxx",
                        value: (settings.info||{}).raw_id || "",
                        onChange: (e) => patchInfo({ raw_id: e.target.value }),
                      }),
                    )
                  : null,
              ),
              h(
                "div",
                { className: "pc-row", style: { marginTop: 8 } },
                h(
                  Field,
                  { label: "认证主题", grow: false },
                  h("input", {
                    className: "pc-in",
                    placeholder: "如：XX银行股份有限公司",
                    value: (settings.info||{}).cert_subject || "",
                    onChange: (e) => patchInfo({ cert_subject: e.target.value }),
                  }),
                ),
                h(
                  Field,
                  { label: "账号类型", grow: false },
                  h("input", {
                    className: "pc-in",
                    placeholder: platformMeta(settings.platform).type,
                    value: (settings.info||{}).account_type || "",
                    onChange: (e) => patchInfo({ account_type: e.target.value }),
                  }),
                ),
              ),
            ),
            h(
              "div",
              { className: "pc-flex", style: { marginTop: 14 } },
              h(
                "button",
                { className: "pc-btn primary", onClick: runAnalyze, disabled: !canAnalyze },
                busy === "analyze"
                  ? h("span", null, h("span", { className: "pc-spin" }), "分析中…（AI 研判 97 项约需 1~3 分钟）")
                  : "开始检测",
              ),
              busy === "analyze"
                ? h("span", { className: "pc-muted", style: { fontSize: 11.5 } }, "请勿关闭页面")
                : null,
            ),
          ),

          // 错误
          error
            ? h(
                "div",
                { className: "pc-alert err" },
                h("div", { className: "pc-alert-h" }, "出错了"),
                h("div", { className: "pc-err" }, error),
                h(
                  "div",
                  { className: "pc-flex", style: { marginTop: 10 } },
                  h("button", { className: "pc-btn sm", onClick: () => setError(null) }, "知道了"),
                ),
              )
            : null,

          // ③ 结果
          result && stats
            ? h(
                "div",
                null,
                h(
                  Card,
                  {
                    step: "3",
                    title: "检测结果",
                    note:
                      (result.policy?.name || "") +
                      "（" +
                      (result.policy?.n_chars ?? 0) +
                      " 字）· " +
                      ((STANDARD_META[result.standard || settings.standard] || {}).label || ""),
                  },
                  h(
                    "div",
                    { className: "pc-stats" },
                    h(Stat, { label: "检测项总数", value: stats.total }),
                    h(Stat, {
                      label: "不符合",
                      value: stats.nonconform,
                      color: stats.nonconform ? "var(--dsw-alias-state-error-primary)" : null,
                    }),
                    h(Stat, {
                      label: "待核实",
                      value: stats.pending,
                      color: stats.pending ? "var(--dsw-alias-state-warn-primary)" : null,
                    }),
                    h(Stat, {
                      label: "符合",
                      value: stats.conform,
                      color: "var(--dsw-alias-state-success-primary)",
                    }),
                    h(Stat, { label: "其中问题项", value: stats.issue }),
                    h(Stat, { label: "其中建议项", value: stats.suggest }),
                  ),
                  // 说明这一轮用的是哪套标准，以及另一套会是什么结果，免得用户不知道切换点在哪
                  h(
                    "div",
                    { className: "pc-muted", style: { fontSize: 11.5, marginTop: 8 } },
                    "本次按「" +
                      ((STANDARD_META[result.standard || settings.standard] || {}).label || "") +
                      "」判定：" +
                      ((STANDARD_META[result.standard || settings.standard] || {}).hint || "") +
                      "。换档请改上方的「判定标准」，然后重新点开始检测。",
                  ),
                  result.ai && !result.ai.used && result.ai.reason
                    ? h(
                        "div",
                        { className: "pc-alert warn", style: { marginTop: 12, marginBottom: 0 } },
                        h("div", { className: "pc-alert-h" }, "AI 研判未生效"),
                        h("div", { style: { fontSize: 12 } }, result.ai.reason),
                        h(
                          "div",
                          { className: "pc-muted", style: { fontSize: 11.5, marginTop: 4 } },
                          "当前结果来自本地关键词规则，结论仍然可用，但语义理解不如 AI 准。",
                        ),
                      )
                    : null,
                  result.ai && result.ai.used
                    ? h(
                        "div",
                        { className: "pc-muted", style: { fontSize: 11.5, marginTop: 8 } },
                        "AI 研判已启用（" + (result.ai.model || settings.model) + "）" +
                          (result.ai.fallbackCount
                            ? "；其中 " + result.ai.fallbackCount + " 项 AI 未给出结论，沿用规则引擎结果"
                            : ""),
                      )
                    : null,
                ),

                // 待人工清单 —— 用户明确说这部分他自己做，所以单独置顶
                result.worklistStats && result.worklistStats.needed
                  ? h(
                      "div",
                      { className: "pc-alert warn" },
                      h(
                        "div",
                        { className: "pc-alert-h" },
                        "需要你本人完成的部分（" + result.worklistStats.needed + " 项）",
                      ),
                      h(
                        "div",
                        { style: { fontSize: 12, marginBottom: 9 } },
                        "这些项光看政策文本判不出来，必须实测功能或抓包才能定案。报告里会如实写成「待人工实测核实」。",
                      ),
                      h(
                        "div",
                        { className: "pc-checks" },
                        Object.entries(result.worklistStats.byKind || {}).map(([k, v]) =>
                          h("div", { key: k }, "· " + k + "：" + v + " 项"),
                        ),
                      ),
                      h(
                        "button",
                        {
                          className: "pc-btn sm",
                          style: { marginTop: 10 },
                          onClick: () => setFilter("manual"),
                        },
                        "只看这些项",
                      ),
                    )
                  : null,

                // 筛选
                h(
                  "div",
                  { className: "pc-tabs" },
                  [
                    ["nonconform", "不符合 " + counts.nonconform],
                    ["pending", "待核实 " + counts.pending],
                    ["manual", "需人工 " + counts.manual],
                    ["conform", "符合 " + counts.conform],
                    ["all", "全部 " + counts.all],
                  ].concat(counts.na ? [["na", "不适用 " + counts.na]] : [])
                    .map(([key, label]) =>
                    h(
                      "button",
                      {
                        key,
                        className: "pc-tab" + (filter === key ? " on" : ""),
                        onClick: () => setFilter(key),
                      },
                      label,
                    ),
                  ),
                ),

                // 列表
                h(
                  "div",
                  { className: "pc-list" },
                  grouped.length === 0
                    ? h("div", { className: "pc-empty" }, "这个筛选下没有检测项")
                    : grouped.map((group) =>
                        h(
                          "div",
                          { key: group.section },
                          h("div", { className: "pc-sec" }, group.section),
                          group.rows.map((row) => {
                            const ov = overrides[row.no];
                            const eff = ov ? { ...row, ...ov } : row;
                            const meta = CONCLUSION_META[eff.conclusion] || {
                              color: "var(--dsw-alias-state-idle-primary)",
                            };
                            const w = needsManual[row.no];
                            const open = expanded[row.no];
                            return h(
                              "div",
                              { key: row.no, className: "pc-item" },
                              h(
                                "div",
                                {
                                  className: "pc-item-hd",
                                  onClick: () =>
                                    setExpanded((p) => ({ ...p, [row.no]: !p[row.no] })),
                                },
                                h("div", {
                                  className: "pc-dot",
                                  style: { background: meta.color },
                                }),
                                h("div", { className: "pc-no" }, row.no),
                                h("div", { className: "pc-title" }, row.title),
                                h(
                                  "div",
                                  { className: "pc-badges" },
                                  eff.conclusion !== "符合"
                                    ? h(
                                        "span",
                                        {
                                          className: "pc-badge solid",
                                          style: { background: meta.color },
                                        },
                                        eff.conclusion,
                                      )
                                    : h("span", { className: "pc-badge" }, "符合"),
                                  h(
                                    "span",
                                    { className: "pc-badge" },
                                    row.priority === "问题项" ? "问题项" : "建议项",
                                  ),
                                  w
                                    ? h(
                                        "span",
                                        { className: "pc-badge manual" },
                                        w.kind || "需人工",
                                      )
                                    : null,
                                  // 这一项有宽松判据、且当前结论是"符合"——严格档下会被判不符合。
                                  // 标出来，用户切档时才知道差异在哪。
                                  row.lenientDiffers &&
                                  eff.conclusion === "符合" &&
                                  (result.standard || settings.standard) === "lenient"
                                    ? h(
                                        "span",
                                        { className: "pc-badge loose", title: "严格标准下此项会被判不符合" },
                                        "宽松放行",
                                      )
                                    : null,
                                  !eff.auto ? h("span", { className: "pc-badge" }, "已改") : null,
                                ),
                              ),
                              open
                                ? h(
                                    "div",
                                    { className: "pc-body" },
                                    h(
                                      "div",
                                      { className: "pc-kv" },
                                      h("div", { className: "k" }, "检测要求"),
                                      h("div", { className: "v" }, row.requirement),
                                    ),
                                    h(
                                      "div",
                                      { className: "pc-kv" },
                                      h("div", { className: "k" }, "分类"),
                                      h("div", { className: "v" }, row.classification),
                                    ),
                                    h(
                                      "div",
                                      { className: "pc-kv" },
                                      h("div", { className: "k" }, "检测标准规范"),
                                      h("div", { className: "v pc-mono" }, row.standard),
                                    ),
                                    w
                                      ? h(
                                          "div",
                                          { className: "pc-kv" },
                                          h("div", { className: "k" }, "需要你做的事"),
                                          h(
                                            "div",
                                            {
                                              className: "v",
                                              style: { color: "var(--dsw-alias-state-warn-primary)" },
                                            },
                                            w.hint || w.reason,
                                          ),
                                        )
                                      : null,
                                    eff.evidence && eff.evidence.length
                                      ? h(
                                          "div",
                                          { className: "pc-kv" },
                                          h("div", { className: "k" }, "政策原文依据"),
                                          h(
                                            "div",
                                            { className: "v", style: { fontSize: 11.5 } },
                                            eff.evidence.join("\n"),
                                          ),
                                        )
                                      : null,
                                    h(
                                      "div",
                                      { className: "pc-edit" },
                                      h(
                                        Field,
                                        { label: "结论" },
                                        h(
                                          "select",
                                          {
                                            className: "pc-sel",
                                            value: eff.conclusion,
                                            onChange: (e) => setConcl(row.no, e.target.value),
                                          },
                                          ["符合", "不符合", "待核实", "不适用"].map((c) =>
                                            h("option", { key: c, value: c }, c),
                                          ),
                                        ),
                                      ),
                                      h(
                                        Field,
                                        { label: "测试过程 / 判定理由（写入报告）", grow: true },
                                        h("textarea", {
                                          className: "pc-ta",
                                          style: { minHeight: 64 },
                                          value: eff.process || "",
                                          onChange: (e) => setProcess(row.no, e.target.value),
                                        }),
                                      ),
                                      h(
                                        Field,
                                        { label: "整改建议（写入报告与汇总表）", grow: true },
                                        h("textarea", {
                                          className: "pc-ta",
                                          style: { minHeight: 64 },
                                          value: eff.advice || "",
                                          onChange: (e) => setAdvice(row.no, e.target.value),
                                        }),
                                      ),
                                    ),
                                    ov
                                      ? h(
                                          "div",
                                          { className: "pc-flex", style: { marginTop: 8 } },
                                          h(
                                            "button",
                                            {
                                              className: "pc-btn sm",
                                              onClick: () =>
                                                setOverrides((p) => {
                                                  const next = { ...p };
                                                  delete next[row.no];
                                                  return next;
                                                }),
                                            },
                                            "撤销我的修改",
                                          ),
                                        )
                                      : null,
                                  )
                                : null,
                            );
                          }),
                        ),
                      ),
                ),

                // ④ 导出
                h(
                  Card,
                  { step: "4", title: "导出结果", note: "格式与内部模板逐项对齐" },
                  h(
                    "div",
                    { className: "pc-flex" },
                    h(
                      "button",
                      {
                        className: "pc-btn primary",
                        onClick: runExport,
                        disabled: busy === "export",
                      },
                      busy === "export"
                        ? h("span", null, h("span", { className: "pc-spin" }), "生成中…")
                        : "导出 Word 报告 + Excel 汇总表",
                    ),
                    h(
                      "span",
                      { className: "pc-muted", style: { fontSize: 11.5 } },
                      "汇总表只收录「不符合」项（与你的实际产出规则一致），报告含全部 97 项",
                    ),
                  ),
                  exported
                    ? h(
                        "div",
                        { style: { marginTop: 14 } },
                        h("div", { className: "pc-sep" }),
                        h(
                          "div",
                          { className: "pc-kv" },
                          h("div", { className: "k" }, "已生成"),
                          h(
                            "div",
                            { className: "v" },
                            h(
                              "div",
                              { className: "pc-flex", style: { marginTop: 4 } },
                              h(
                                "button",
                                {
                                  className: "pc-btn sm",
                                  onClick: () =>
                                    triggerDownload(
                                      API + "/download?path=" + encodeURIComponent(exported.docx.path),
                                      exported.docx.name,
                                      "docx",
                                      setExported,
                                      setError,
                                    ),
                                },
                                "下载报告 " + Math.round(exported.docx.size / 1024) + " KB",
                              ),
                              h(
                                "button",
                                {
                                  className: "pc-btn sm",
                                  onClick: () =>
                                    triggerDownload(
                                      API + "/download?path=" + encodeURIComponent(exported.xlsx.path),
                                      exported.xlsx.name,
                                      "xlsx",
                                      setExported,
                                      setError,
                                    ),
                                },
                                "下载汇总表 " + Math.round(exported.xlsx.size / 1024) + " KB",
                              ),
                            ),
                          ),
                        ),
                        h(
                          "div",
                          { className: "pc-muted pc-mono", style: { fontSize: 10.5, marginTop: 8 } },
                          exported.docx.savedTo
                            ? h("div", null, "报告已保存：", exported.docx.savedTo)
                            : exported.docx.path,
                          h("br"),
                          exported.xlsx.savedTo
                            ? h("div", null, "汇总表已保存：", exported.xlsx.savedTo)
                            : exported.xlsx.path,
                        ),
                      )
                    : null,
                ),
              )
            : null,

          h(
            "div",
            { className: "pc-muted", style: { fontSize: 11, marginTop: 22, textAlign: "center" } },
            "隐私合规检测工作台 · 抓包与软件测试仍由你本人完成，本工具只负责政策文本部分的判定与成文",
          ),
        ),
      );
    }

    /* ───────────────────── 侧栏图标 ───────────────────── */

    function PanelIcon(props) {
      const size = Number.isFinite(props && props.size) ? props.size : 16;
      return h(
        "svg",
        {
          viewBox: "0 0 16 16",
          width: size,
          height: size,
          fill: "none",
          stroke: "currentColor",
          strokeWidth: 1.2,
          "aria-hidden": "true",
          style: { display: "block" },
        },
        h("path", { d: "M3.2 2.2h7.2l2.4 2.4v9.2H3.2z", strokeLinejoin: "round" }),
        h("path", { d: "M10.2 2.4v2.3H12.5", strokeLinejoin: "round" }),
        h("path", { d: "M5.2 7.6h5.6M5.2 9.9h3.6", strokeLinecap: "round" }),
        h("circle", { cx: 10.6, cy: 11.4, r: 1.5 }),
        h("path", { d: "M10.6 10.4v.5l.4.3", strokeLinecap: "round" }),
      );
    }

    /* ───────────────────── 注册 ───────────────────── */

    const inject = ["slots"];

    function apply(ctx) {
      try {
        // layout 是可选依赖（不放进 inject，避免和 ui-layout 强耦合）；
        // 拿不到只是少了「返回对话」按钮的作用，侧栏行依然能切走。
        layoutService = null;
        try {
          if (typeof ctx.get === "function") layoutService = ctx.get("layout") ?? null;
          if (layoutService === null) layoutService = ctx.layout ?? null;
        } catch (err) {
          layoutService = null;
        }

        ctx.effect(() => installStyles(), "dsh-privacy-compliance: styles");

        // main 必须先于侧栏行就绪，否则宿主会拒绝选中一个没有页面的行。
        let mainReady = false;
        let listReady = false;
        let listDispose = null;

        const syncEntry = () => {
          if (mainReady && listReady && listDispose === null) {
            listDispose = ctx.slots.register(
              {
                name: "sidebar.panellist",
                id: PANEL_ID,
                order: PANEL_ORDER,
                label: () => "隐私合规检测",
              },
              PanelIcon,
            );
            return;
          }
          if ((!mainReady || !listReady) && listDispose !== null) {
            try {
              listDispose();
            } catch {}
            listDispose = null;
          }
        };

        ctx.slots.inject("main", () => {
          const dispose = ctx.slots.register(
            {
              name: "main",
              key: PANEL_ID,
              inject: () => ({ presentation: "panel" }),
            },
            Panel,
          );
          mainReady = true;
          syncEntry();
          return () => {
            mainReady = false;
            syncEntry();
            try {
              dispose();
            } catch {}
          };
        });

        ctx.slots.inject("sidebar.panellist", () => {
          listReady = true;
          syncEntry();
          return () => {
            listReady = false;
            syncEntry();
          };
        });

        ctx.effect(
          () => () => {
            try {
              if (listDispose !== null) listDispose();
            } catch {}
            listDispose = null;
          },
          "dsh-privacy-compliance: sidebar entry",
        );
      } catch (error) {
        console.error("[dsh-privacy-compliance] client apply() failed:", error);
      }
    }

    exports.apply = apply;
    exports.inject = inject;
    return module.exports;
  },
});
