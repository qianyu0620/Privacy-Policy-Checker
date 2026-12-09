/**
 * 隐私合规检测工作台 —— Host 半。
 *
 * 这一半只做三件事：
 *   1. 把浏览器发来的请求转成一次 Python 子进程调用（privacy_cli.py），把 JSON 结果送回去；
 *   2. 把导出的 docx / xlsx 从磁盘读出来交给浏览器下载；
 *   3. 向 Agent 注册三个工具，让模型也能直接驱动同一套分析。
 *
 * 为什么把重活放在 Python 子进程里：docx/openpyxl 的改写逻辑已经在
 * privacy-compliance-tool/privacy_compliance 里写完并验证过（模板外科手术式替换），在 Node 侧重写一遍
 * 只会引入格式漂移。这里只负责搬运。
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve as resolvePath, basename, sep } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

/**
 * 插件包所在目录。这个包里 index.js 与后端（privacy_compliance/ + scripts/ + data/ + templates/）
 * 平级，所以「仓库根」就是插件目录本身。
 * 但为了兼容「插件装在某个子目录、后端在上一级」的旧布局，这里做一次探测。
 */
const PLUGIN_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = existsSync(join(PLUGIN_DIR, "privacy_compliance"))
  ? PLUGIN_DIR
  : dirname(PLUGIN_DIR);

const PLUGIN_NAME = "dsh-privacy-compliance";
const API_PREFIX = "/api/dsh-privacy-compliance";

/**
 * 默认的解释器探测顺序：优先环境变量，再试几个常见位置。
 * 具体路径在面板里可改，改完存在浏览器本地。
 */
const PY_CANDIDATES = [
  process.env.PRIVACY_PYTHON,
  process.env.DSH_PYTHON,
  // DSH 自带的运行时里通常已经装好 python-docx / openpyxl / lxml
  ...(() => {
    try {
      const base = join(homedir(), ".dsh", "dsh-runtimes");
      return readdirSync(base).map((d) =>
        join(base, d, "dependencies", "python", "bin", "python3"),
      );
    } catch {
      return [];
    }
  })(),
  "/opt/homebrew/bin/python3",
  "/usr/local/bin/python3",
  "/usr/bin/python3",
].filter(Boolean);

/** 这个解释器有没有 docx / openpyxl / lxml —— 没有就换下一个。 */
function hasDeps(python) {
  try {
    const r = spawnSync(python, ["-c", "import docx, openpyxl, lxml"], { timeout: 8000 });
    return r.status === 0;
  } catch {
    return false;
  }
}

function detectPython() {
  for (const p of PY_CANDIDATES) {
    try {
      if (!existsSync(p)) continue;
      if (hasDeps(p)) return p;
    } catch {
      /* 忽略不可读路径 */
    }
  }
  // 都不满足就退回第一个存在的，让 /probe 去报缺依赖
  for (const p of PY_CANDIDATES) {
    try {
      if (existsSync(p)) return p;
    } catch {
      /* 忽略 */
    }
  }
  return "python3";
}

/** 默认工作目录与解释器。UI 上可改，改完存在浏览器本地。 */
const DEFAULTS = {
  // 插件包与后端（privacy_compliance/ + scripts/）平级，默认工作目录就是包根。
  projectRoot: process.env.PRIVACY_ROOT || REPO_ROOT,
  python: detectPython(),
  outDir: "",
};

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};

const BODY_LIMIT = 24 * 1024 * 1024; // 政策 docx 转 base64 后可能上 M，留足余量

/* ────────────────────────── 基础工具 ────────────────────────── */

function writeJson(res, status, body, headers = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { ...JSON_HEADERS, ...headers });
  res.end(payload);
}

function isIPv4Loopback(v4) {
  const parts = v4.split(".");
  return (
    parts.length === 4 &&
    parts[0] === "127" &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  );
}

function isLoopbackAddress(address) {
  if (address === undefined) return false;
  const normalized = address.toLowerCase();
  if (normalized === "::1") return true;
  if (normalized.startsWith("::ffff:")) return isIPv4Loopback(normalized.slice(7));
  return isIPv4Loopback(normalized);
}

function isLoopbackHostname(hostname) {
  if (hostname === "localhost" || hostname === "[::1]") return true;
  return isIPv4Loopback(hostname);
}

/**
 * 只服务本机浏览器。
 *
 * 这个插件会在用户机器上读写文件、拉起 Python 进程，所以必须挡住
 * 外部页面发起的跨站请求：检查来源是不是环回、有没有经过反代、
 * 浏览器的 Sec-Fetch-Site 是否标记为跨站、Origin 是否同源。
 */
function isLoopbackRequest(request) {
  if (!isLoopbackAddress(request.socket?.remoteAddress)) return false;
  if (request.headers["cf-connecting-ip"] || request.headers["x-forwarded-for"]) return false;
  const host = request.headers.host;
  if (typeof host !== "string") return false;
  let hostUrl;
  try {
    hostUrl = new URL("http://" + host);
  } catch {
    return false;
  }
  if (!isLoopbackHostname(hostUrl.hostname)) return false;
  if (request.headers["sec-fetch-site"] === "cross-site") return false;
  const origin = request.headers.origin;
  if (origin === undefined) return true;
  try {
    return new URL(origin).host === hostUrl.host;
  } catch {
    return false;
  }
}

/** 读请求体。超限直接抛，避免有人往磁盘里灌东西。 */
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > BODY_LIMIT) {
        reject(new Error("请求体过大"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text.trim() ? JSON.parse(text) : {});
      } catch (error) {
        reject(new Error("请求体不是合法 JSON：" + error.message));
      }
    });
    req.on("error", reject);
  });
}

/**
 * 解析请求里的运行配置。
 *
 * 优先级：请求体 > 环境变量 > 插件包所在目录（仅开发期可用）。
 * python 留空时自动在常见路径里挑一个存在的，都没有就交给 PATH。
 */
function runtimeConfig(input = {}) {
  const projectRoot = String(
    input.projectRoot || DEFAULTS.projectRoot || process.env.PRIVACY_ROOT || REPO_ROOT,
  );
  const python = String(input.python || DEFAULTS.python || detectPython(projectRoot));
  // 默认导出到本地版同一个目录：抓包/实测由本人做，报告往往两边都开，
  // 同一个 out 目录才不会出现「面板里导出的找不到」。
  const outDir = String(
    input.outDir || DEFAULTS.outDir || join(homedir(), ".privacy-compliance", "out"),
  );
  return { projectRoot, python, outDir };
}

/* ────────────────────────── Python 桥 ────────────────────────── */

/**
 * 跑一次 privacy_cli.py：请求 JSON 从 stdin 进，结果 JSON 从 stdout 出。
 * stdout 上的任何非 JSON 噪声都算故障——脚本约定日志只写 stderr。
 */
function runCli(command, payload, cfg, { timeoutMs = 600000 } = {}) {
  const cliPath = join(cfg.projectRoot, "scripts", "privacy_cli.py");
  return new Promise((resolve) => {
    if (!existsSync(cliPath)) {
      resolve({
        ok: false,
        error:
          "找不到后端脚本：" +
          cliPath +
          "。请在面板里把「项目目录」改成 privacy-compliance-tool 的真实路径。",
        code: "missing-cli",
      });
      return;
    }
    let child;
    try {
      child = spawn(cfg.python, [cliPath, command], {
        cwd: cfg.projectRoot,
        env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (error) {
      resolve({ ok: false, error: "无法启动 Python：" + error.message, code: "spawn-failed" });
      return;
    }

    const outChunks = [];
    const errChunks = [];
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {}
      finish({
        ok: false,
        code: "timeout",
        error:
          "Python 处理超过 " +
          Math.round(timeoutMs / 1000) +
          " 秒被中止。若开了 AI 研判，可减少批大小或先关掉 AI 再试。",
      });
    }, timeoutMs);
    timer.unref?.();

    child.stdout.on("data", (c) => outChunks.push(c));
    child.stderr.on("data", (c) => errChunks.push(c));
    child.on("error", (error) => {
      clearTimeout(timer);
      finish({ ok: false, error: "Python 进程出错：" + error.message, code: "spawn-failed" });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const stdout = Buffer.concat(outChunks).toString("utf8").trim();
      const stderr = Buffer.concat(errChunks).toString("utf8").trim();
      if (!stdout) {
        finish({
          ok: false,
          code: "empty-output",
          error:
            "后端没有返回内容（退出码 " +
            code +
            "）。" +
            (stderr ? "\n" + stderr.slice(-1200) : ""),
        });
        return;
      }
      try {
        const parsed = JSON.parse(stdout);
        if (parsed && parsed.ok === false && stderr && !parsed.detail) {
          parsed.detail = stderr.slice(-1500);
        }
        finish(parsed);
      } catch (error) {
        finish({
          ok: false,
          code: "bad-output",
          error:
            "后端输出不是合法 JSON：" +
            stdout.slice(0, 600) +
            (stderr ? "\n--- stderr ---\n" + stderr.slice(-1200) : ""),
        });
      }
    });

    try {
      child.stdin.end(JSON.stringify(payload || {}), "utf8");
    } catch (error) {
      finish({ ok: false, error: "写入 stdin 失败：" + error.message, code: "stdin-failed" });
    }
  });
}

/* ────────────────────────── 路由 ────────────────────────── */

/**
 * 把浏览器传来的政策文件落到临时目录，交给 Python 按文件解析。
 * 直接在 Node 里解析 docx 没有意义——Python 那边的解析器已经处理过
 * 长段拼接型（支付宝）和带标题样式型（微信）两种极端版面。
 */
function persistUpload(fileName, base64) {
  const safeName = String(fileName || "policy.docx").replace(/[\\/:*?"<>|]/g, "_");
  const dir = join(tmpdir(), "dsh-privacy-compliance");
  mkdirSync(dir, { recursive: true });
  const target = join(dir, Date.now() + "_" + safeName);
  writeFileSync(target, Buffer.from(String(base64 || ""), "base64"));
  return target;
}

function betaEnabled(config = {}) {
  const value = config.betaPackageAnalysisEnabled ?? process.env.BETA_PACKAGE_ANALYSIS_ENABLED;
  return value === true || value === 1 || String(value).toLowerCase() === "true";
}

function runBetaPython(script, payload, cfg) {
  try {
    const result = spawnSync(cfg.python || detectPython(), ["-c", script], {
      cwd: cfg.projectRoot,
      input: JSON.stringify(payload || {}),
      encoding: "utf8",
      timeout: 120000,
      env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
    });
    if (result.error) return { ok: false, error: result.error.message, code: "spawn-failed" };
    const out = String(result.stdout || "").trim();
    if (!out) return { ok: false, error: String(result.stderr || "beta parser returned no output").trim(), code: "empty-output" };
    return JSON.parse(out);
  } catch (error) {
    return { ok: false, error: String(error?.message || error), code: "beta-failed" };
  }
}

const BETA_PARSE_SCRIPT = `import json,sys
from beta_package_analysis.api import analyze_bytes, analyze_file
p=json.load(sys.stdin)
try:
  if p.get('path'):
    result=analyze_file(p['path'], p.get('options'))
  else:
    import base64
    result=analyze_bytes(base64.b64decode(p.get('dataBase64','')), p.get('name','artifact'))
  print(json.dumps({'ok':True,'result':result}, ensure_ascii=False))
except Exception as e:
  print(json.dumps({'ok':False,'error':str(e),'code':'parse-failed'}, ensure_ascii=False))`;

function makeRoutes(ctx, logger, pluginConfig = {}) {
  const guard = (handler) => async (req, res) => {
    if (!isLoopbackRequest(req)) {
      writeJson(res, 403, { ok: false, error: "forbidden: loopback-only" });
      return;
    }
    try {
      await handler(req, res);
    } catch (error) {
      logger.warn(`[${PLUGIN_NAME}] route error: ${error?.message ?? error}`);
      try {
        writeJson(res, 500, { ok: false, error: String(error?.message ?? error) });
      } catch {}
    }
  };

  const probe = guard(async (req, res) => {
    const body = await readBody(req).catch(() => ({}));
    const cfg = runtimeConfig(body);
    const result = await runCli("probe", {}, cfg, { timeoutMs: 60000 });
    writeJson(res, 200, { ...result, config: cfg });
  });

  const policy = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const payload = { ...body };
    if (body.fileBase64) {
      payload.path = persistUpload(body.fileName, body.fileBase64);
      delete payload.fileBase64;
    }
    const result = await runCli("policy", payload, cfg, { timeoutMs: 120000 });
    writeJson(res, 200, result);
  });

  const analyze = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const payload = { ...body };
    if (body.fileBase64) {
      payload.path = persistUpload(body.fileName, body.fileBase64);
      delete payload.fileBase64;
    }
    const result = await runCli("analyze", payload, cfg, { timeoutMs: 900000 });
    writeJson(res, 200, result);
  });

  const exportRoute = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const result = await runCli("export", { ...body, outDir: cfg.outDir }, cfg, {
      timeoutMs: 300000,
    });
    writeJson(res, 200, result);
  });

  const download = guard(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const raw = url.searchParams.get("path") ?? "";
    if (!raw) {
      writeJson(res, 400, { ok: false, error: "缺少 path 参数" });
      return;
    }
    const target = resolvePath(raw);
    // 只允许下载本插件产出目录里的文件，避免这个接口变成任意文件读取
    const cfg = runtimeConfig({});
    const allowed = [resolvePath(cfg.outDir), resolvePath(join(cfg.projectRoot, "out"))];
    const inAllowed = allowed.some(
      (dir) => target === dir || target.startsWith(dir + sep),
    );
    if (!inAllowed) {
      writeJson(res, 403, { ok: false, error: "只允许下载导出目录内的文件" });
      return;
    }
    if (!existsSync(target)) {
      writeJson(res, 404, { ok: false, error: "文件不存在：" + target });
      return;
    }
    const buf = readFileSync(target);
    const name = basename(target);
    const isDocx = name.endsWith(".docx");
    res.writeHead(200, {
      "content-type": isDocx
        ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        : "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "content-length": String(buf.length),
      "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(name)}`,
      "cache-control": "no-store",
    });
    res.end(buf);
  });

  const WEB_STATIC = join(REPO_ROOT, "webui", "static");
  const CTYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
  };

  function sendStatic(res, file) {
    const full = join(WEB_STATIC, file);
    if (!existsSync(full)) {
      writeJson(res, 404, { ok: false, error: "找不到界面文件：" + file });
      return;
    }
    const ext = file.slice(file.lastIndexOf("."));
    res.writeHead(200, {
      "content-type": CTYPES[ext] ?? "application/octet-stream",
      // 界面文件名固定、内容随版本变；关掉强缓存，重载插件后立刻生效
      "cache-control": "no-cache",
    });
    res.end(readFileSync(full));
  }

  const uiApp = guard(async (req, res) => sendStatic(res, "app.js"));
  const uiStyle = guard(async (req, res) => sendStatic(res, "style.css"));

  const uiIndex = guard(async (req, res) => {
    const full = join(WEB_STATIC, "index.html");
    if (!existsSync(full)) {
      writeJson(res, 404, { ok: false, error: "找不到界面文件：index.html" });
      return;
    }
    let html = readFileSync(full, "utf8");
    // 本地版把 /static 与 /api 写死在自己的根上；嵌进 DSH 时要挪到插件前缀下。
    html = html.split('href="/static/').join('href="' + API_PREFIX + '/ui/');
    html = html.split('src="/static/').join('src="' + API_PREFIX + '/ui/');
    const boot = '<script>window.__PC_API_BASE__ = ' + JSON.stringify(API_PREFIX) + ';</script>';
    html = html.replace("</head>", boot + "</head>");
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" });
    res.end(html);
  });

  /* ── 界面：直接复用本地版 webui/static ──
   *
   * 这里刻意不再手写一份 React 面板。之前那份是插件先有的，后来本地版把
   * 自动保存、项目栏、模型连通性测试、六平台口径都做全了，两边就分叉了——
   * 面板缺功能、导出走老路径，用户一眼就能看出「没同步」。现在面板只负责
   * 把这个页面嵌进中间栏，界面和接口各只有一份实现。
   */
  const uploadRoute = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const result = await runCli("upload", body, cfg, { timeoutMs: 180000 });
    writeJson(res, 200, result);
  });

  const testModel = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const result = await runCli("test_model", body, cfg, { timeoutMs: 90000 });
    writeJson(res, 200, result);
  });

  const projects = guard(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const id = (url.searchParams.get("id") ?? "").trim();
    const cfg = runtimeConfig({});
    const result = await runCli(id ? "project_get" : "projects", id ? { id } : {}, cfg, {
      timeoutMs: 60000,
    });
    writeJson(res, 200, result);
  });

  // 第三方 SDK 清单网址：模型不能上网，由本机把网页抓成纯文本再交给模型。
  const fetchUrl = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("fetch_url", body, cfg, { timeoutMs: 45000 });
    writeJson(res, 200, result);
  });

  const projectSave = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const result = await runCli("project_save", body, cfg, { timeoutMs: 60000 });
    writeJson(res, 200, result);
  });

  const projectDelete = guard(async (req, res) => {
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    const result = await runCli("project_delete", body, cfg, { timeoutMs: 60000 });
    writeJson(res, 200, result);
  });

  const betaParse = guard(async (req, res) => {
    if (!betaEnabled(pluginConfig)) {
      writeJson(res, 404, { ok: false, error: "beta package analysis disabled" });
      return;
    }
    const body = await readBody(req);
    const cfg = runtimeConfig(body);
    if (!body.path && !body.dataBase64) {
      writeJson(res, 400, { ok: false, error: "path or dataBase64 is required" });
      return;
    }
    writeJson(res, 200, runBetaPython(BETA_PARSE_SCRIPT, body, cfg));
  });

  const health = guard(async (req, res) => {
    // 面板里嵌的是本地版界面，它读 python / outDir / providers 来填顶栏与下拉;
    // 这里必须回同一份形状，否则界面上会显示 undefined。
    const cfg = runtimeConfig({});
    const info = await runCli("health", { outDir: cfg.outDir }, cfg, { timeoutMs: 30000 });
    if (!info.ok) {
      writeJson(res, 200, { ok: false, error: info.error, config: cfg, defaults: DEFAULTS });
      return;
    }
    writeJson(res, 200, { ...info, plugin: PLUGIN_NAME, config: cfg, defaults: DEFAULTS });
  });

  return [
    { kind: "exact", path: `${API_PREFIX}/health`, handler: health },
    ...(betaEnabled(pluginConfig) ? [{ kind: "exact", path: `${API_PREFIX}/artifact/parse`, handler: betaParse }] : []),
    { kind: "exact", path: `${API_PREFIX}/probe`, handler: probe },
    { kind: "exact", path: `${API_PREFIX}/policy`, handler: policy },
    { kind: "exact", path: `${API_PREFIX}/analyze`, handler: analyze },
    { kind: "exact", path: `${API_PREFIX}/export`, handler: exportRoute },
    { kind: "exact", path: `${API_PREFIX}/download`, handler: download },
    { kind: "exact", path: `${API_PREFIX}/upload`, handler: uploadRoute },
    { kind: "exact", path: `${API_PREFIX}/test-model`, handler: testModel },
    { kind: "exact", path: `${API_PREFIX}/fetch-url`, handler: fetchUrl },
    { kind: "exact", path: `${API_PREFIX}/projects`, handler: projects },
    { kind: "exact", path: `${API_PREFIX}/projects/save`, handler: projectSave },
    { kind: "exact", path: `${API_PREFIX}/projects/delete`, handler: projectDelete },
    { kind: "exact", path: `${API_PREFIX}/ui`, handler: uiIndex },
    { kind: "exact", path: `${API_PREFIX}/ui/`, handler: uiIndex },
    { kind: "exact", path: `${API_PREFIX}/ui/app.js`, handler: uiApp },
    { kind: "exact", path: `${API_PREFIX}/ui/style.css`, handler: uiStyle },
  ];
}

/* ────────────────────────── Agent 工具 ────────────────────────── */

function textBlocks(text) {
  return [{ type: "text", text: String(text ?? "") }];
}

function summarizeAnalyze(result, limit = 12) {
  if (!result.ok) return "分析失败：" + result.error;
  const st = result.stats || {};
  const bad = (result.rows || []).filter((r) => r.conclusion === "不符合");
  const stdLabel =
    result.standard === "lenient"
      ? "宽松（只报完全没提与自相矛盾）"
      : "严格（正式报告口径）";
  const lines = [
    `平台：${result.platform}`,
    `判定标准：${stdLabel}`,
    `政策：${result.policy?.name || "未命名"}（${result.policy?.n_chars ?? 0} 字）`,
    `合计 ${st.total} 项：符合 ${st.conform}、不符合 ${st.nonconform}、待核实 ${st.pending}`,
    `其中问题项 ${st.issue}、建议项 ${st.suggest}`,
    result.ai?.used ? `AI 研判：已启用（${result.ai.model}）` : `AI 研判：未启用${result.ai?.reason ? "（" + result.ai.reason + "）" : ""}`,
  ];
  if (bad.length) {
    lines.push("", `不符合项（${bad.length}）：`);
    for (const r of bad.slice(0, limit)) {
      lines.push(`- ${r.no} ${r.title}（${r.priority}）`);
    }
    if (bad.length > limit) lines.push(`- 其余 ${bad.length - limit} 项见完整结果`);
  }
  const ws = result.worklistStats;
  if (ws) {
    const kinds = Object.entries(ws.byKind || {})
      .map(([k, v]) => `${k} ${v}`)
      .join("、");
    lines.push("", `待人工处理 ${ws.needed} 项${kinds ? "（" + kinds + "）" : ""}`);
  }
  return lines.join("\n");
}

function makeTools(ctx, logger, pluginConfig = {}) {
  const commonParams = {
    projectRoot: {
      type: "string",
      description: "privacy-compliance-tool 项目目录；省略则用默认路径。",
    },
    python: {
      type: "string",
      description: "Python 解释器绝对路径；省略则用 DSH 自带的运行时。",
    },
  };

  const probeTool = {
    name: "privacy_compliance_probe",
    description:
      "检查隐私合规检测后端是否就绪：模板文件是否存在、docx/openpyxl 是否可导入、各平台规则库是否加载到 97 项检测项。诊断导出失败时先跑它。",
    parameters: { type: "object", additionalProperties: false, properties: { ...commonParams } },
    output: {
      schema: { type: "object", additionalProperties: true },
      render(_args, value) {
        if (!value || value.ok === false) {
          return textBlocks("环境检查失败：" + (value?.error ?? "未知错误"));
        }
        const checks = (value.checks || [])
          .map((c) => `${c.ok ? "✓" : "✗"} ${c.name}${c.ok ? "" : " — " + (c.path || "")}`)
          .join("\n");
        const plats = Object.entries(value.platforms || {})
          .map(([k, v]) => `${k}: ${v.rules} 项规则，其中 ${v.with_checks} 项带自动判定条件`)
          .join("\n");
        return textBlocks(`${checks}\n\n规则库：\n${plats}\n\nPython：${value.python}`);
      },
    },
    async execute(args) {
      const cfg = runtimeConfig(args || {});
      return runCli("probe", {}, cfg, { timeoutMs: 60000 });
    },
  };

  const analyzeTool = {
    name: "privacy_compliance_analyze",
    description:
      "对一份公众号/生活号隐私政策做 97 项个人信息合规检测。可传本地文件路径或政策正文。platform 取 weixin/gzghao/zhifubao/miniapp/harmony/app 六种口径之一。返回逐项结论、统计、以及哪些项必须由人工实测/抓包才能定案。",
    parameters: {
      type: "object",
      additionalProperties: false,
      properties: {
        platform: {
          type: "string",
          enum: ["weixin", "gzghao", "zhifubao", "miniapp", "harmony", "app"],
          description: "平台口径：weixin=微信服务号、gzghao=微信公众号、zhifubao=支付宝生活号、miniapp/小程序、harmony/鸿蒙元服务、app/移动应用。默认 weixin。",
        },
        path: { type: "string", description: "隐私政策文件路径（docx/txt/md/pdf）。" },
        text: { type: "string", description: "或直接给政策正文纯文本。" },
        name: { type: "string", description: "政策名称，用于报告标题。" },
        useAi: {
          type: "boolean",
          description: "是否用 DeepSeek 做语义研判（需要 apiKey）。不填则只用本地关键词规则。",
        },
        apiKey: { type: "string", description: "DeepSeek API Key；useAi=true 时必填。" },
        model: { type: "string", description: "模型名，默认 deepseek-chat。" },
        standard: {
          type: "string",
          enum: ["strict", "lenient"],
          description:
            "判定口径。strict（默认）=正式报告口径，政策没写/写得含糊/前后不一致都算问题；lenient=只报「完全没提」和「自相矛盾」，放行「提了但不够细」；功能可用性问题两档都报。",
        },
        ...commonParams,
      },
    },
    output: {
      schema: { type: "object", additionalProperties: true },
      render(_args, value) {
        return textBlocks(summarizeAnalyze(value));
      },
    },
    async execute(args) {
      const cfg = runtimeConfig(args || {});
      const payload = { ...(args || {}) };
      delete payload.projectRoot;
      delete payload.python;
      return runCli("analyze", payload, cfg, { timeoutMs: 900000 });
    },
  };

  const exportTool = {
    name: "privacy_compliance_export",
    description:
      "把 privacy_compliance_analyze 的结果导出成两份文件：与内部模板逐字节对齐的 Word 检测报告（含封面、概述、检测信息、检测范围、检测依据、汇总表、97 项检测详情）和 Excel 检测结果汇总表。需先跑 analyze 拿到 rows，再原样传回来。",
    parameters: {
      type: "object",
      additionalProperties: false,
      properties: {
        platform: { type: "string", enum: ["weixin", "gzghao", "zhifubao", "miniapp", "harmony", "app"], description: "平台口径。" },
        productName: {
          type: "string",
          description: "检测对象名称，如「XX银行信用卡服务号」，会出现在封面与文件名里。",
        },
        appName: { type: "string", description: "应用类型，如「微信服务号」；省略则用 productName。" },
        standard: {
          type: "string",
          enum: ["strict", "lenient"],
          description:
            "判定口径，必须与 analyze 时用的一致。lenient 的导出文件名会自动带「_宽松口径」，不会覆盖正式报告。",
        },
        rows: {
          type: "array",
          description: "逐项结果数组，元素为 analyze 返回的 rows。",
          items: { type: "object", additionalProperties: true },
        },
        info: {
          type: "object",
          additionalProperties: true,
          description: "2.1 基本信息表内容，键为行标题（公众号名称/类型/微信号/原始ID/认证主题/账号类型）。",
        },
        stamp: { type: "string", description: "文件名里的日期戳，如 20261103。" },
        ...commonParams,
      },
      required: ["productName", "rows"],
    },
    output: {
      schema: { type: "object", additionalProperties: true },
      render(_args, value) {
        if (!value || value.ok === false) return textBlocks("导出失败：" + (value?.error ?? "未知错误"));
        const d = value.docx || {};
        const x = value.xlsx || {};
        return textBlocks(
          `已导出：\n- Word 报告：${d.path}（${Math.round((d.size || 0) / 1024)} KB）\n- Excel 汇总表：${x.path}（${Math.round((x.size || 0) / 1024)} KB）`,
        );
      },
    },
    async execute(args) {
      const cfg = runtimeConfig(args || {});
      const payload = { ...(args || {}) };
      delete payload.projectRoot;
      delete payload.python;
      payload.outDir = cfg.outDir;
      return runCli("export", payload, cfg, { timeoutMs: 300000 });
    },
  };

  const betaTool = {
    name: "beta_package_analysis_parse",
    description: "Beta: parse APK/WXAPKG artifact metadata when explicitly enabled.",
    parameters: { type: "object", additionalProperties: false, properties: {
      path: { type: "string" }, dataBase64: { type: "string" }, name: { type: "string" }, ...commonParams,
    } },
    output: { schema: { type: "object", additionalProperties: true }, render(_args, value) { return textBlocks(JSON.stringify(value)); } },
    async execute(args) {
      if (!betaEnabled(pluginConfig)) return { ok: false, error: "beta package analysis disabled" };
      const cfg = runtimeConfig(args || {}); const payload = { ...(args || {}) }; delete payload.projectRoot; delete payload.python;
      return runBetaPython(BETA_PARSE_SCRIPT, payload, cfg);
    },
  };
  const disposers = [probeTool, analyzeTool, exportTool, ...(betaEnabled(pluginConfig) ? [betaTool] : [])].map((tool) => {
    try {
      return ctx.tools.register(tool);
    } catch (error) {
      logger.warn(`[${PLUGIN_NAME}] 注册工具 ${tool.name} 失败：${error?.message ?? error}`);
      return () => {};
    }
  });
  return () => disposers.forEach((d) => d());
}

/* ────────────────────────── 入口 ────────────────────────── */

export const name = PLUGIN_NAME;
// 两个服务都必须声明：漏一个，cordis 会在访问 ctx.tools / ctx.webServer 时
// 直接抛 "cannot get property ... without inject"，整条插件行都不会激活。
export const inject = ["webServer", "tools"];

export function apply(ctx, config = {}) {
  const logger = ctx.logger ?? console;
  if (config?.projectRoot) DEFAULTS.projectRoot = String(config.projectRoot);
  if (config?.python) DEFAULTS.python = String(config.python);

  ctx.effect(() => {
    const disposers = makeRoutes(ctx, logger, config).map((route) => {
      try {
        return ctx.webServer.register(route);
      } catch (error) {
        logger.warn(
          `[${PLUGIN_NAME}] 注册路由 ${route.path} 失败（可能已被占用）：${error?.message ?? error}`,
        );
        return () => {};
      }
    });
    return () => disposers.forEach((dispose) => {
      try {
        dispose();
      } catch {}
    });
  }, `${PLUGIN_NAME}: http routes`);

  if (ctx.tools) {
    ctx.effect(() => makeTools(ctx, logger, config), `${PLUGIN_NAME}: agent tools`);
  }
}
