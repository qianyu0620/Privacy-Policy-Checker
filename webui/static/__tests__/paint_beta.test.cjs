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

check("概览展示中文应用名与包体积，忽略 @0x 资源引用", () => {
  reset();
  paintBetaResult(mkRes({
    manifest: { package: "com.demo.app", versionName: "2.1.0", label: "示例应用" },
    appSize: "18.5MB",
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("应用 示例应用"), "缺应用名：" + t);
  assert.ok(t.includes("大小 18.5MB"), "缺包体积：" + t);

  reset();
  paintBetaResult(mkRes({
    manifest: { package: "com.demo.app", versionName: "2.1.0", label: "@0x7f0e0001" },
  }));
  assert.ok(!nodes.betaSummary.allText().includes("@0x7f0e0001"), "不应直接暴露 @0x 资源 ID");
});

check("未加固时也展示跨端架构与敏感跨端 API", () => {
  reset();
  paintBetaResult(mkRes({
    packer: {
      packed: false,
      packers: [],
      frameworks: ["Flutter", "uni-app"],
      crossPlatformApis: ["uni.getLocation", "plus.device.getInfo"],
    },
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("跨端架构：Flutter、uni-app"), "缺跨端架构：" + t);
  assert.ok(t.includes("敏感跨端 API：uni.getLocation、plus.device.getInfo"), "缺敏感跨端 API：" + t);
});

check("概览展示静态破壳穿透摘要", () => {
  reset();
  paintBetaResult(mkRes({
    packer: { packed: true, packers: ["示例加固"], warning: "检出加固壳" },
    pierce: {
      realApplication: "com.demo.RealApp",
      sdkIds: ["amap", "umeng"],
      hiddenDex: ["assets/sub.dat"],
      nativeDomainsCount: 3,
      arscStrings: 1200,
    },
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("静态破壳穿透："), "缺破壳穿透前缀：" + t);
  assert.ok(t.includes("真实 Application com.demo.RealApp"), "缺真实 Application：" + t);
  assert.ok(t.includes("还原 SDK 2 个"), "缺还原 SDK 数：" + t);
  assert.ok(t.includes("伪装/嵌套 DEX 1 个"), "缺伪装 DEX 数：" + t);
  assert.ok(t.includes("原生 SO 域名 3 个"), "缺原生 SO 域名数：" + t);
  assert.ok(t.includes("ARSC 字符串 1200 条"), "缺 ARSC 字符串数：" + t);
});

check("SDK 合规门禁在缺失倾向不符合时标红", () => {
  reset();
  paintBetaResult(mkRes({
    dexGraph: {
      sdkComplianceGates: [
        { sdkId: "amap", sdkName: "高德定位 SDK", status: "missing", suggested: "倾向不符合" },
        { sdkId: "umeng", sdkName: "友盟统计 SDK", status: "present", suggested: "需实测" },
      ],
    },
  }));
  const sum = nodes.betaSummary;
  const t = sum.allText();
  assert.ok(t.includes("SDK 合规门禁："), "缺门禁摘要：" + t);
  assert.ok(t.includes("未见前置 1 项（高德定位 SDK）"), "缺未见前置：" + t);
  assert.ok(t.includes("已见前置 1 项"), "缺已见前置：" + t);
  assert.ok(sum.findAll("bad").some((n) => n.textContent.includes("SDK 合规门禁")), "倾向不符合门禁应标红");

  reset();
  paintBetaResult(mkRes({
    macho: {
      sdkComplianceGates: [
        { sdkId: "umeng", sdkName: "友盟统计 SDK", status: "present", suggested: "需实测" },
      ],
    },
  }));
  const sum2 = nodes.betaSummary;
  assert.ok(sum2.allText().includes("已见前置 1 项"), "应合并 macho 门禁：" + sum2.allText());
  assert.ok(!sum2.findAll("bad").some((n) => n.textContent.includes("SDK 合规门禁")), "无倾向不符合时不应标红");
});

check("网络安全配置展示明文流量与用户证书风险", () => {
  reset();
  paintBetaResult(mkRes({
    manifest: {
      package: "com.demo.net",
      networkSecurityDetail: {
        baseCleartext: true,
        trustUserCerts: true,
        cleartextDomains: ["api.example.com"],
        entry: "res/xml/net_sec.xml",
      },
    },
  }));
  const sum = nodes.betaSummary;
  const t = sum.allText();
  assert.ok(t.includes("网络安全配置："), "缺网络安全配置：" + t);
  assert.ok(t.includes("全局允许 HTTP 明文流量"), "缺明文提示：" + t);
  assert.ok(t.includes("信任用户自装 CA 证书"), "缺用户证书提示：" + t);
  assert.ok(t.includes("明文白名单域名 1 个（api.example.com）"), "缺明文域名：" + t);
  assert.ok(t.includes("res/xml/net_sec.xml"), "缺配置路径：" + t);
  assert.ok(sum.findAll("bad").some((n) => n.textContent.includes("网络安全配置")), "全局明文应标红");
});

check("概览展示微信小程序 AppID、分包数、插件数与角色", () => {
  reset();
  paintBetaResult(mkRes({
    format: "wxapkg",
    platform: "miniapp",
    bundleId: "",
    manifest: {},
    appId: "wx0000000000000000",
    appSize: "3.25MB",
    packageRole: "miniapp",
    parts: 4,
    fileCount: 88,
    appConfig: {
      pluginsDetail: [{ alias: "demo", provider: "wx1111111111111111" }],
      embeddedAppIdList: ["wx2222222222222222"],
    },
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("AppID wx0000000000000000"), "缺 AppID：" + t);
  assert.ok(t.includes("分包 4 个"), "缺分包数：" + t);
  assert.ok(t.includes("文件 88 个"), "缺文件数：" + t);
  assert.ok(t.includes("引用插件 1 个"), "缺插件数：" + t);
  assert.ok(t.includes("半屏/跳转小程序 1 个"), "缺半屏跳转数：" + t);

  reset();
  paintBetaResult(mkRes({
    format: "wxapkg",
    platform: "miniapp",
    packageRole: "plugin",
    fileCount: 12,
  }));
  assert.ok(nodes.betaSummary.allText().includes("小程序插件包"), "缺插件包标识");
});

check("概览展示微信小程序调用行为风险并标红高危项", () => {
  reset();
  paintBetaResult(mkRes({
    format: "wxapkg",
    platform: "miniapp",
    bundleId: "",
    manifest: {},
    miniappRisks: {
      earlyUngatedCalls: [{ api: "wx.getLocation" }],
      pollingCalls: [{ api: "wx.getClipboardData" }],
      forcedOpenSetting: [{ module: "pages/a.js" }],
      sensitiveStorageKeys: [{ key: "session_key", severity: "high" }],
      jsJumpTargets: [{ appId: "wx1111111111111111" }],
      vagueAuthPrompts: [{ desc: "用于登录" }],
    },
  }));
  const sum = nodes.betaSummary;
  const t = sum.allText();
  assert.ok(t.includes("调用行为风险："), "缺风险前缀：" + t);
  assert.ok(t.includes("启动/首屏未门禁调用 1 处"), "缺首屏风险：" + t);
  assert.ok(t.includes("定时器轮询 1 处"), "缺轮询风险：" + t);
  assert.ok(t.includes("拒绝后强制引导授权 1 处"), "缺强索权风险：" + t);
  assert.ok(t.includes("敏感本地缓存 1 项"), "缺缓存风险：" + t);
  assert.ok(t.includes("代码跳转小程序 1 个"), "缺跳转风险：" + t);
  assert.ok(t.includes("模糊授权用途 1 处"), "缺模糊用途：" + t);
  assert.ok(sum.findAll("bad").some((n) => n.textContent.includes("调用行为风险")), "高危行为风险应标红");
});

check("概览展示鸿蒙 HAP / .app 模块数、探测 Scheme、权限数与合规门禁", () => {
  reset();
  paintBetaResult(mkRes({
    format: "hap",
    platform: "harmony",
    bundleId: "com.demo.hm",
    manifest: {},
    appName: "示例鸿蒙应用",
    moduleCount: 3,
    permissions: ["ohos.permission.INTERNET", "ohos.permission.LOCATION"],
    querySchemes: ["weixin", "alipays"],
    sdkComplianceGates: [
      { sdkId: "amap", sdkName: "高德定位鸿蒙 SDK", status: "missing", suggested: "倾向不符合" },
    ],
  }));
  const sum = nodes.betaSummary;
  const t = sum.allText();
  assert.ok(t.includes("应用 示例鸿蒙应用"), "缺鸿蒙应用名：" + t);
  assert.ok(t.includes("模块 3 个"), "缺模块数：" + t);
  assert.ok(t.includes("探测 Scheme 2 个"), "缺探测 Scheme：" + t);
  assert.ok(t.includes("权限 2 项"), "缺顶层权限数：" + t);
  assert.ok(t.includes("未见前置 1 项（高德定位鸿蒙 SDK）"), "缺鸿蒙门禁：" + t);
  assert.ok(sum.findAll("bad").some((n) => n.textContent.includes("SDK 合规门禁")), "鸿蒙门禁缺失应标红");

  reset();
  paintBetaResult(mkRes({
    format: "hap",
    platform: "harmony",
    manifest: {},
    appName: "$string:app_name",
  }));
  assert.ok(!nodes.betaSummary.allText().includes("$string:app_name"), "不应直接暴露 $string: 资源引用");
});

check("概览展示 iOS IPA 应用名、探测 Scheme 与后台模式", () => {
  reset();
  paintBetaResult(mkRes({
    format: "ipa",
    platform: "ios",
    bundleId: "com.demo.ios",
    manifest: {},
    appName: "示例苹果应用",
    querySchemes: ["weixin"],
    backgroundModes: ["location", "audio"],
  }));
  const t = nodes.betaSummary.allText();
  assert.ok(t.includes("应用 示例苹果应用"), "缺 iOS 应用名：" + t);
  assert.ok(t.includes("探测 Scheme 1 个"), "缺探测 Scheme：" + t);
  assert.ok(t.includes("后台模式 location/audio"), "缺后台模式：" + t);
});

console.log("\n" + pass + " passed, " + fail + " failed");
process.exit(fail ? 1 : 0);
