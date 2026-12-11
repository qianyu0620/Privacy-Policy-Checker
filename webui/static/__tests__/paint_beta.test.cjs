/* paintBetaResult 的渲染契约测试。
 *
 * 这段代码的价值全在「AI 建议不能被当成已核实的结论」：
 * 模型给的建议如果渲染得跟前面那些静态证据一样（同样的小圆点、同样地位），
 * 使用者扫一眼就会把它当结论写进报告。所以这里钉住的是**呈现语义**：
 *   - AI 建议必须单独成块 .beta-ai，且带「AI 建议」来源标识；
 *   - 没有 AI 结果时必须显示 aiNote（说明为什么没有），不能静默留白；
 *   - AI 全部失败时必须出现红字，不能让页面看起来一切正常。
 *
 * 用 node 跑：node webui/static/__tests__/paint_beta.test.cjs
 */
"use strict";
const fs = require("fs");
const path = require("path");
const assert = require("assert");

const SRC = fs.readFileSync(path.join(__dirname, "..", "app.js"), "utf8");

// 从 app.js 里抠出 paintBetaResult + 它依赖的两个常量表。
// 直接 eval 整个 app.js 不行：它是个 IIFE，启动就要摸 document 上几十个节点、
// 还要起定时器。抠函数是唯一能只测这段逻辑的办法。
function extract(name) {
  const start = SRC.indexOf("function " + name + "(");
  assert.ok(start > 0, "找不到函数 " + name);
  let i = SRC.indexOf("{", start), depth = 0, end = -1;
  for (let j = i; j < SRC.length; j++) {
    const c = SRC[j];
    if (c === "{") depth++;
    else if (c === "}") { depth--; if (depth === 0) { end = j + 1; break; } }
  }
  assert.ok(end > 0, "函数体没闭合 " + name);
  return SRC.slice(start, end);
}

function extractConst(name) {
  const m = SRC.match(new RegExp("const " + name + " = \\{[\\s\\S]*?\\n  \\};"));
  assert.ok(m, "找不到常量 " + name);
  return m[0];
}

// 极简 DOM：只需要 createElement/appendChild/className/textContent/innerHTML。
function makeEl(tag) {
  const el = {
    tagName: tag, className: "", _text: "", children: [], innerHTML: "",
    appendChild(c) { this.children.push(c); return c; },
    get textContent() {
      if (this.children.length) return this.children.map((c) => c.textContent).join("");
      return this._text;
    },
    set textContent(v) { this._text = String(v); this.children.length = 0; },
    // 深度优先收集整棵子树的文本
    allText() {
      const out = [];
      (function walk(n) {
        if (n._text) out.push(n._text);
        n.children.forEach(walk);
      })(el);
      return out.join(" ");
    },
    findAll(cls) {
      const out = [];
      (function walk(n) {
        if ((n.className || "").split(/\s+/).includes(cls)) out.push(n);
        n.children.forEach(walk);
      })(el);
      return out;
    },
  };
  return el;
}

const nodes = {};
["betaSummary", "betaFindings", "betaRawWrap"].forEach((id) => { nodes[id] = makeEl("div"); });

global.document = { createElement: makeEl, getElementById: (id) => nodes[id] || null };
global.window = {};

const $ = (id) => document.getElementById(id);

const code = [
  "const $ = (id) => document.getElementById(id);",
  extractConst("PLATFORM_META"),
  extractConst("BETA_KIND_LABEL"),
  extractConst("BETA_SUGGEST_CLS"),
  extract(("paintBetaResult")),
  "return paintBetaResult;",
].join("\n");
const paintBetaResult = new Function(code)();

function reset() {
  nodes.betaSummary = makeEl("div");
  nodes.betaFindings = makeEl("div");
  nodes.betaRawWrap = makeEl("div");
  document.getElementById = (id) => nodes[id] || null;
}

let pass = 0, fail = 0;
function check(label, fn) {
  try { fn(); console.log("  ok   " + label); pass++; }
  catch (e) { console.log("  FAIL " + label + "\n       " + e.message); fail++; }
}

function mkFinding(extra) {
  return Object.assign({
    no: "5.1.1.1", title: "App无隐私政策", kind: "policy",
    evidence: ["包内未检出隐私政策入口"], ask: "抓包确认首屏是否展示政策",
    suggested: "需实测", confidence: "high",
  }, extra || {});
}

function mkRes(extra) {
  return Object.assign({
    bundleId: "com.demo.bank", versionName: "1.0", platform: "android",
    judgeStats: { byKind: { policy: 1, manifest: 1 }, suspectedNonconform: 1 },
    findings: [mkFinding()],
  }, extra || {});
}

console.log("paintBetaResult");

check("AI 建议单独成块并标明来源", () => {
  reset();
  paintBetaResult(mkRes({
    findings: [mkFinding({
      ai: { conclusion: "待核实", reason: "须抓包确认调用时机。", evidence: "READ_CONTACTS",
            advice: "在通讯录界面抓包。", confidence: 0.72 },
      aiConclusion: "待核实", aiReason: "须抓包确认调用时机。",
    })],
  }));
  const box = nodes.betaFindings.findAll("beta-ai");
  assert.strictEqual(box.length, 1, "应有 1 个 .beta-ai 块");
  const txt = box[0].allText();
  assert.ok(/AI\s*建议/.test(txt), "缺「AI 建议」来源标识：" + txt);
  assert.ok(txt.includes("须抓包确认调用时机。"), "未渲染 reason");
  assert.ok(txt.includes("READ_CONTACTS"), "未渲染引用事实");
  assert.ok(txt.includes("在通讯录界面抓包。"), "未渲染 advice");
  assert.ok(/7[0-9]%/.test(txt), "未渲染置信度：" + txt);
});

check("AI 结论为不符合时用醒目样式", () => {
  reset();
  paintBetaResult(mkRes({
    findings: [mkFinding({
      ai: { conclusion: "不符合", reason: "政策与实现矛盾。", confidence: 0.8 },
      aiConclusion: "不符合", aiReason: "政策与实现矛盾。",
    })],
  }));
  const box = nodes.betaFindings.findAll("beta-ai")[0];
  assert.ok(box, "缺 .beta-ai 块");
  assert.ok(box.findAll("bad").length > 0, "不符合 应有 bad 样式");
});

check("无 AI 结果但给 aiNote 时显示原因", () => {
  reset();
  paintBetaResult(mkRes({
    findings: [mkFinding({ aiNote: "AI 研判失败，已保留静态证据" })],
  }));
  assert.ok(!nodes.betaFindings.findAll("beta-ai").length, "无 AI 时不该有 .beta-ai");
  assert.ok(nodes.betaFindings.allText().includes("AI 研判失败"),
    "应把 aiNote 显示出来：" + nodes.betaFindings.allText());
});

check("AI 已用但全部失败要在概览出红字", () => {
  reset();
  paintBetaResult(mkRes({
    ai: { used: false, reason: "AI 研判全部失败（Key 无效），已降级为规则引擎结果。",
          aiJudged: 0, fallbackCount: 2, failedBatches: [] },
    findings: [mkFinding({ aiNote: "AI 研判失败" })],
  }));
  const sum = nodes.betaSummary;
  assert.ok(sum.allText().includes("AI 研判全部失败"), "概览缺失败说明：" + sum.allText());
  assert.ok(sum.findAll("bad").length > 0, "失败必须是红字样式");
});

check("AI 成功时概览给结论分布与免责", () => {
  reset();
  paintBetaResult(mkRes({
    ai: { used: true, total: 2, aiJudged: 2, byAiConclusion: { "待核实": 1, "不符合": 1 },
          failedBatches: [] },
    findings: [mkFinding({ ai: { conclusion: "待核实", reason: "r" }, aiConclusion: "待核实" })],
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("AI 研判 2 项"), "缺计数：" + t);
  assert.ok(t.includes("待核实 1"), "缺分布：" + t);
  assert.ok(t.includes("须本人确认"), "缺免责：" + t);
});

check("部分批次失败时列出批次", () => {
  reset();
  paintBetaResult(mkRes({
    ai: { used: true, aiJudged: 1, byAiConclusion: { "待核实": 1 },
          failedBatches: ["批次 5.8.6.1：HTTP 500"] },
    findings: [mkFinding({ ai: { conclusion: "待核实", reason: "r" }, aiConclusion: "待核实" })],
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("HTTP 500"), "未列出失败批次：" + t);
});

check("静态证据仍在且最多显示 4 条", () => {
  reset();
  paintBetaResult(mkRes({
    findings: [mkFinding({ evidence: ["e1", "e2", "e3", "e4", "e5", "e6"] })],
  }));
  const lis = nodes.betaFindings.findAll("beta-ev")[0].children;
  const texts = lis.map((l) => l.textContent);
  assert.strictEqual(texts.length, 5, "4 条 + 1 条省略提示");
  assert.ok(texts[4].includes("另有 2 条"), "省略提示数字不对：" + texts[4]);
});

check("无 findings 时列表隐藏", () => {
  reset();
  paintBetaResult(mkRes({ findings: [] }));
  assert.ok(nodes.betaFindings.className.includes("hidden"), "空结果应隐藏列表");
});

check("解析出错时提示不能吞掉", () => {
  reset();
  paintBetaResult(mkRes({ error: "不是有效的 APK" }));
  assert.ok(nodes.betaSummary.allText().includes("不是有效的 APK"), "解析错误未显示");
});

check("每个 judge 产出的 kind 都有中文标签", () => {
  // 从 judge.py 扫出所有 _ev("kind", ...) 的第一个参数
  const py = fs.readFileSync(
    path.join(__dirname, "..", "..", "..", "beta_package_analysis", "judge.py"), "utf8");
  const kinds = new Set();
  py.replace(/_ev\(\s*"([a-z-]+)"/g, (_, k) => { kinds.add(k); return _; });
  assert.ok(kinds.size > 5, "没扫到 kind，正则可能失效");
  const labels = new Function(extractConst("BETA_KIND_LABEL") +
    "\nreturn BETA_KIND_LABEL;")();
  const missing = [...kinds].filter((k) => !labels[k]);
  assert.deepStrictEqual(missing, [],
    "以下 kind 没有中文标签，界面会直接显示英文 slug：" + missing.join(", "));
});

console.log("\n" + pass + " passed, " + fail + " failed");
process.exit(fail ? 1 : 0);
