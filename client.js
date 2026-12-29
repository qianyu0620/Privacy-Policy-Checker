/**
 * 隐私合规检测工作台 —— Client 半（浏览器）。
 *
 * 面板本身不再手写第二套界面。插件先有面板、本地版后做全（自动保存、项目栏、
 * 模型连通性测试、六平台口径、下载走 blob），两边一分叉，面板就只剩老功能，
 * 用户一眼看出「没同步」。现在面板只做一件事：把本地版那一页嵌进中间栏，
 * 界面和接口各只有一份实现，Host 半负责把同一批接口挂在插件前缀下。
 */
window.__ModuleLoader__.load({
  id: "privacy-policy-checker",
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

    const React = require("react");
    const h = React.createElement;

    const API = "/api/dsh-privacy-compliance";
    const PANEL_ID = "dsh-privacy-compliance";
    const PANEL_ORDER = 50; // plugins 0 / schedule 10 / taskboard 20 / agents 30 / mcp-connector 40

    /**
     * 面板占满中间栏后，要回对话面板必须走 layout 服务的 selectPanel(null)。
     * layout 是可选依赖（不进 inject），取不到时退化成 no-op。
     */
    let layoutService = null;

    function backToConversation() {
      try {
        layoutService?.selectPanel?.(null);
      } catch (err) {
        console.error("[dsh-privacy-compliance] selectPanel(null) failed:", err);
      }
    }

    /**
     * iframe 里点「下载」后由这里代办：
     * fetch → blob → createObjectURL → 桌面壳 fileActions.save。
     * 这是 DSH 桌面壳官方 file-actions 插件的同款路径：直接点链接会被协议门禁
     * 打回空响应，落盘就是 0 字节的空文件。
     */
    async function saveFromIframe(url, name) {
      const desktop = globalThis.dshDesktop && globalThis.dshDesktop.fileActions;
      let blob = null;
      const res = await fetch(url, { referrerPolicy: "no-referrer" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      blob = await res.blob();
      if (!blob || !blob.size) throw new Error("下载内容为空");
      if (desktop && typeof desktop.save === "function") {
        const objectUrl = URL.createObjectURL(blob);
        try {
          const result = await desktop.save({
            url: objectUrl,
            mode: "download",
            name,
            mediaType: blob.type || undefined,
          });
          if (result && result.status === "cancelled") return { ok: false, cancelled: true };
          return { ok: true, path: result && result.path, name };
        } finally {
          URL.revokeObjectURL(objectUrl);
        }
      }
      // 浏览器环境（非桌面壳）：官方同款 anchor + blob 点击
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = name;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 30000);
      return { ok: true, name };
    }

    function installDownloadBridge() {
      const onMessage = async (ev) => {
        const d = ev.data;
        if (!d || d.type !== "pc-download" || !d.url) return;
        if (typeof window !== "undefined" && window.location && window.location.origin && window.location.origin !== "null" && ev.origin && ev.origin !== window.location.origin) {
          return;
        }
        let targetUrl = "";
        try {
          const u = new URL(String(d.url), window.location.origin);
          if (u.origin !== window.location.origin || u.pathname !== API + "/download") return;
          targetUrl = u.href;
        } catch {
          return;
        }
        let payload;
        try {
          payload = { type: "pc-download-done", ...(await saveFromIframe(targetUrl, d.name || "导出文件")) };
        } catch (err) {
          payload = { type: "pc-download-done", ok: false, error: String(err && err.message ? err.message : err), name: d.name };
        }
        try {
          const targetOrigin = (typeof window !== "undefined" && window.location && window.location.origin && window.location.origin !== "null")
            ? window.location.origin
            : "*";
          ev.source?.postMessage(payload, targetOrigin);
        } catch (err) {
          console.error("[dsh-privacy-compliance] postMessage back failed:", err);
        }
      };
      window.addEventListener("message", onMessage);
      return () => window.removeEventListener("message", onMessage);
    }

    /* ───────────────────── 样式 ───────────────────── */

    const STYLE_ID = "dsh-privacy-compliance-style";
    const CSS = `
.pc-root {
  /* 面板宿主是 .centerCol：只有 flex，没有 position。绝对定位会一路上溯到
     含侧边栏的三栏框架，把左侧图标列表盖住，用户就切不走了。 */
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
  min-width: 0;
  height: 100%;
  box-sizing: border-box;
  background: var(--dsw-alias-bg-base);
  color: var(--dsw-alias-label-primary);
}
.pc-top {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 16px;
  border-bottom: 1px solid rgba(118, 118, 128, 0.22);
  flex: 0 0 auto;
}
.pc-title {
  font-size: 13px;
  font-weight: 600;
  letter-spacing: -0.01em;
}
.pc-spacer { flex: 1 1 auto; }
.pc-btn {
  font: inherit;
  font-size: 12px;
  font-weight: 500;
  padding: 4px 12px;
  border-radius: 980px;
  border: 1px solid rgba(118, 118, 128, 0.28);
  background: transparent;
  color: inherit;
  cursor: pointer;
  line-height: 1.45;
  transition: background 0.14s, border-color 0.14s;
}
.pc-btn:hover { background: rgba(118, 118, 128, 0.12); border-color: rgba(118, 118, 128, 0.44); }
.pc-link {
  font-size: 12px;
  opacity: 0.78;
  color: inherit;
  text-decoration: none;
  padding: 4px 9px;
  border-radius: 980px;
}
.pc-link:hover { opacity: 1; background: rgba(118, 118, 128, 0.12); }
.pc-frame {
  flex: 1 1 auto;
  min-height: 0;
  width: 100%;
  border: 0;
  display: block;
  background: var(--dsw-alias-bg-base);
  color-scheme: light dark;
}
`;

    function installStyles() {
      if (typeof document === "undefined") return () => {};
      if (document.getElementById(STYLE_ID)) return () => {};
      const style = document.createElement("style");
      style.id = STYLE_ID;
      style.textContent = CSS;
      document.head.appendChild(style);
      return () => {
        try {
          style.remove();
        } catch {}
      };
    }

    /* ───────────────────── 面板 ───────────────────── */

    /**
     * iframe 是独立文档，拿不到宿主的主题变量，只能靠 prefers-color-scheme，
     * 而它跟的是操作系统、不是 DSH 主题。所以由这里量出宿主实际底色，
     * 把 light/dark 传给 iframe（内层监听 pc-theme 消息，写到 data-theme）。
     */
    function hostIsDark() {
      try {
        const raw = getComputedStyle(document.documentElement)
          .getPropertyValue("--dsw-alias-bg-base")
          .trim();
        const m = /^#?([0-9a-f]{6})$/i.exec(raw);
        if (m) {
          const n = parseInt(m[1], 16);
          const lum = 0.2126 * ((n >> 16) & 255) + 0.7152 * ((n >> 8) & 255) + 0.0722 * (n & 255);
          return lum < 128;
        }
        const m3 = /^#([0-9a-f]{3})$/i.exec(raw);
        if (m3) {
          const r = parseInt(m3[1][0] + m3[1][0], 16);
          const g = parseInt(m3[1][1] + m3[1][1], 16);
          const b = parseInt(m3[1][2] + m3[1][2], 16);
          const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
          return lum < 128;
        }
        const rgb = /^rgba?\(\s*(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)/i.exec(raw);
        if (rgb) {
          const lum = 0.2126 * Number(rgb[1]) + 0.7152 * Number(rgb[2]) + 0.0722 * Number(rgb[3]);
          return lum < 128;
        }
      } catch (err) { /* 读不到就按浅色 */ }
      return null;
    }

    function Panel() {
      const frameRef = React.useRef(null);

      const push = () => {
        const dark = hostIsDark();
        const win = frameRef.current && frameRef.current.contentWindow;
        if (!win || dark === null) return;
        try {
          const targetOrigin = (typeof window !== "undefined" && window.location && window.location.origin && window.location.origin !== "null")
            ? window.location.origin
            : "*";
          win.postMessage({ type: "pc-theme", dark }, targetOrigin);
        } catch (err) { /* 跨域或未加载，忽略 */ }
      };

      // 首帧 + 主题变化（宿主换主题不会通知插件，观察根节点属性即可）
      React.useEffect(() => {
        push();
        const node = frameRef.current;
        const onLoad = () => push();
        if (node) node.addEventListener("load", onLoad);
        let mo = null;
        try {
          mo = new MutationObserver(push);
          mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class", "style", "data-theme"] });
        } catch (err) { /* 观察失败就只靠 load 一次 */ }
        return () => {
          if (node) node.removeEventListener("load", onLoad);
          if (mo) mo.disconnect();
        };
      }, []);

      return h(
        "div",
        { className: "pc-root" },
        h(
          "div",
          { className: "pc-top" },
          h("span", { className: "pc-title" }, "隐私合规检测工作台"),
          h("span", { className: "pc-spacer" }),
          h(
            "a",
            {
              className: "pc-link",
              href: API + "/ui/",
              target: "_blank",
              rel: "noreferrer",
            },
            "在新窗口打开",
          ),
          h(
            "button",
            {
              className: "pc-btn",
              type: "button",
              title: "回到 AI 对话",
              onClick: backToConversation,
            },
            "← 返回对话",
          ),
        ),
        h("iframe", {
          ref: frameRef,
          className: "pc-frame",
          src: API + "/ui/",
          title: "隐私合规检测工作台",
        }),
      );
    }

    function PanelIcon({ size = 16 } = {}) {
      const s = typeof size === "number" ? size : 16;
      // 盾牌 + 勾：合规检测的语义，和面板里的报告图标同一套线条
      return h(
        "svg",
        {
          viewBox: "0 0 16 16",
          width: s,
          height: s,
          fill: "none",
          stroke: "currentColor",
          strokeWidth: 1.2,
          "aria-hidden": "true",
          style: { display: "block" },
        },
        h("path", { d: "M8 1.6l4.8 1.9v4.2c0 3.1-2 5.4-4.8 6.7-2.8-1.3-4.8-3.6-4.8-6.7V3.5z", strokeLinejoin: "round" }),
        h("path", { d: "M5.9 7.9l1.6 1.6 3-3.2", strokeLinecap: "round", strokeLinejoin: "round" }),
      );
    }

    /* ───────────────────── 注册 ───────────────────── */

    const inject = ["slots"];

    function apply(ctx) {
      try {
        layoutService = null;
        try {
          if (typeof ctx.get === "function") layoutService = ctx.get("layout") ?? null;
          if (layoutService === null) layoutService = ctx.layout ?? null;
        } catch (err) {
          layoutService = null;
        }

        ctx.effect(() => installStyles(), "dsh-privacy-compliance: styles");
        ctx.effect(() => installDownloadBridge(), "dsh-privacy-compliance: download bridge");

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
