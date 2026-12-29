/* 顶栏步骤导航：滚动到哪个面板就点亮哪一步。
 * 与 app.js 完全解耦——只读 DOM 位置，不碰任何业务状态。
 * 找不到目标节点时静默跳过，不影响主流程。
 */
(() => {
  "use strict";

  const rail = document.getElementById("steps");
  if (!rail) return;

  const links = Array.from(rail.querySelectorAll(".step"));
  const targets = links
    .map((a) => {
      const id = (a.getAttribute("href") || "").slice(1);
      return { link: a, node: id ? document.getElementById(id) : null };
    })
    .filter((t) => t.node);

  if (!targets.length) return;

  // 结果与导出面板初始是 hidden 的：没检测完就不该点亮，也不该能点。
  function usable(t) {
    return !t.node.classList.contains("hidden");
  }

  let current = -1;
  let currentMask = "";

  function paint() {
    const y = window.scrollY + 120; // 让面板标题进入视口上沿就算当前
    let idx = 0;
    targets.forEach((t, i) => {
      if (!usable(t)) return;
      if (t.node.offsetTop <= y) idx = i;
    });
    // 结果面板出现后，滚到底部附近直接算「导出」
    const nearBottom = window.innerHeight + window.scrollY >= document.body.scrollHeight - 80;
    if (nearBottom && targets.length > 1 && usable(targets[targets.length - 1])) {
      idx = targets.length - 1;
    }
    const mask = targets.map((t) => (usable(t) ? "1" : "0")).join("");
    if (idx === current && mask === currentMask) return;
    current = idx;
    currentMask = mask;

    targets.forEach((t, i) => {
      t.link.classList.toggle("on", i === idx);
      t.link.classList.toggle("done", i < idx);
      const ok = usable(t);
      t.link.classList.toggle("dim", !ok);
      if (ok) t.link.removeAttribute("aria-disabled");
      else t.link.setAttribute("aria-disabled", "true");
    });
  }

  // 点未解锁的步骤不跳转
  links.forEach((a) => {
    a.addEventListener("click", (e) => {
      if (a.getAttribute("aria-disabled") === "true") e.preventDefault();
    });
  });

  let ticking = false;
  function onScroll() {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => {
      ticking = false;
      paint();
    });
  }

  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll, { passive: true });

  // 面板显隐由 app.js 控制（classList.remove("hidden")），用 MutationObserver 跟进
  const mo = new MutationObserver(paint);
  targets.forEach((t) => mo.observe(t.node, { attributes: true, attributeFilter: ["class"] }));

  paint();
})();

/* 主题桥：外层面板（client.js）量出 DSH 实际底色后发过来。
 * 没消息时 style.css 退回 prefers-color-scheme（操作系统），
 * 嵌在 DSH 里时以外层为准，这样深浅主题才会跟宿主一致。 */
(() => {
  "use strict";
  function apply(dark) {
    const root = document.documentElement;
    if (dark) root.setAttribute("data-theme", "dark");
    else root.setAttribute("data-theme", "light");
  }
  function parseColorLum(raw) {
    const s = String(raw || "").trim();
    const hex6 = /^#?([0-9a-f]{6})$/i.exec(s);
    if (hex6) {
      const n = parseInt(hex6[1], 16);
      return 0.2126 * ((n >> 16) & 255) + 0.7152 * ((n >> 8) & 255) + 0.0722 * (n & 255);
    }
    const hex3 = /^#([0-9a-f]{3})$/i.exec(s);
    if (hex3) {
      const r = parseInt(hex3[1][0] + hex3[1][0], 16);
      const g = parseInt(hex3[1][1] + hex3[1][1], 16);
      const b = parseInt(hex3[1][2] + hex3[1][2], 16);
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }
    const rgb = /^rgba?\(\s*(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)[,\s]+(\d+(?:\.\d+)?)/i.exec(s);
    if (rgb) {
      return 0.2126 * Number(rgb[1]) + 0.7152 * Number(rgb[2]) + 0.0722 * Number(rgb[3]);
    }
    return null;
  }
  window.addEventListener("message", (ev) => {
    if (typeof window !== "undefined" && window.location && window.location.origin && window.location.origin !== "null" && ev.origin && ev.origin !== window.location.origin) {
      return;
    }
    const d = ev.data;
    if (!d || d.type !== "pc-theme") return;
    apply(Boolean(d.dark));
  });
  // 与宿主同源时不用等消息，直接读一次宿主的令牌（独立打开时读不到就走系统偏好）
  try {
    if (window.parent && window.parent !== window) {
      const raw = window.parent.getComputedStyle(window.parent.document.documentElement)
        .getPropertyValue("--dsw-alias-bg-base").trim();
      const lum = parseColorLum(raw);
      if (lum !== null) apply(lum < 128);
    }
  } catch (err) { /* 跨域就等消息 */ }
})();
