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
import { randomUUID } from "node:crypto";
import { BlockList, isIP } from "node:net";
import { existsSync, mkdirSync, readFileSync, realpathSync, readdirSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, extname, join, resolve as resolvePath, basename, sep } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { StringDecoder } from "node:string_decoder";

/**
 * 插件包所在目录。这个包里 index.js 与后端（privacy_compliance/ + scripts/ + data/ + templates/）
 * 平级，所以「仓库根」就是插件目录本身。
 * 但为了兼容「插件装在某个子目录、后端在上一级」的旧布局，这里做一次探测。
 */
const PLUGIN_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = existsSync(join(PLUGIN_DIR, "privacy_compliance"))
  ? PLUGIN_DIR
  : dirname(PLUGIN_DIR);

const PLUGIN_NAME = "privacy-policy-checker";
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

let cachedPython = "";
function getDetectedPython() {
  if (!cachedPython) cachedPython = detectPython();
  return cachedPython;
}

/** 默认工作目录与解释器。UI 上可改，改完存在浏览器本地。 */
const DEFAULTS = {
  // 插件包与后端（privacy_compliance/ + scripts/）平级，默认工作目录就是包根。
  projectRoot: process.env.PRIVACY_ROOT || REPO_ROOT,
  python: "",
  outDir: "",
};

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

const BODY_LIMIT = 64 * 1024 * 1024; // 政策 docx 转 base64 后可能上 M，与本地 Web 版对齐

// 安装包解析的三条线。
// 为什么要有流式通路：169MB 的银行 APK，base64 后 226MB，走 JSON 意味着浏览器、
// Node、Python 各在内存里放一份（峰值上 GB），还会直接撞上 BODY_LIMIT ——
// 而超限后掐断 socket，浏览器只能看到 "Failed to fetch"，用户完全不知道原因。
// /artifact/parse-stream 让浏览器直接发原始字节，Node 只做管道转发，
// 内存占用与包大小无关，也不落盘（安装包可能含未公开的业务包名）。
const ARTIFACT_MAX_BYTES = 600 * 1024 * 1024; // 原文件上限，与前端 BETA_MAX 一致
const ARTIFACT_JSON_LIMIT = 300 * 1024 * 1024; // 旧版 JSON+base64 通路上限，与本地 Web 版对齐
const ARTIFACT_OPTIONS_MAX = 8 * 1024 * 1024; // 流式通路里选项 JSON 的上限

/* ────────────────────────── 基础工具 ────────────────────────── */

function writeJson(res, status, body, headers = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { ...JSON_HEADERS, ...headers });
  res.end(payload);
}

const LOOPBACK_BLOCKLIST = new BlockList();
LOOPBACK_BLOCKLIST.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK_BLOCKLIST.addAddress("::1", "ipv6");
LOOPBACK_BLOCKLIST.addSubnet("::ffff:127.0.0.0", 104, "ipv6");

function isLoopbackAddress(address) {
  if (!address) return false;
  const clean = String(address).trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  const family = isIP(clean);
  if (family === 4) return LOOPBACK_BLOCKLIST.check(clean, "ipv4");
  if (family === 6) return LOOPBACK_BLOCKLIST.check(clean, "ipv6");
  return false;
}

function isLoopbackHostname(hostname) {
  const clean = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (clean === "localhost") return true;
  return isLoopbackAddress(clean);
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
  if (request.headers["cf-connecting-ip"] || request.headers["x-forwarded-for"] || request.headers["forwarded"]) {
    return false;
  }
  const host = request.headers.host;
  if (typeof host !== "string" || !host.trim() || /[@/?#\\\s]/.test(host)) return false;
  let hostUrl;
  try {
    hostUrl = new URL("http://" + host.trim());
  } catch {
    return false;
  }
  if (hostUrl.username || hostUrl.password || !isLoopbackHostname(hostUrl.hostname)) return false;
  if (request.headers["sec-fetch-site"] === "cross-site") return false;
  const origin = request.headers.origin;
  if (origin === undefined) return true;
  if (typeof origin !== "string" || !origin.trim() || origin.trim().toLowerCase() === "null" || /[@\s]/.test(origin)) {
    return false;
  }
  try {
    const origUrl = new URL(origin.trim());
    if (origUrl.protocol !== "http:" && origUrl.protocol !== "https:") return false;
    if (origUrl.username || origUrl.password) return false;
    return origUrl.host.toLowerCase() === hostUrl.host.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * 读请求体。
 * 超限不能直接 destroy：客户端还在 sendall 时掐断连接，浏览器只会看到
 * "Failed to fetch"，服务端写好的提示一个字都到不了用户眼前。
 * 这里改成「继续把剩下的字节丢掉（不累计进内存），读完后回 413」。
 */
function readBody(req, cap = BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    if (!req) return resolve({});
    if (req.destroyed) {
      const err = new Error("request aborted");
      err.statusCode = 400;
      return reject(err);
    }
    const chunks = [];
    let size = 0;
    let over = false;
    let settled = false;
    const cleanup = () => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("close", onClose);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };
    const onData = (chunk) => {
      size += chunk.length;
      if (over) return;
      if (size > cap) {
        over = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      if (settled) return;
      if (over) {
        const error = new Error(
          "请求体过大（" + (size / 1048576).toFixed(1) + "MB），本接口上限 " +
          Math.round(cap / 1048576) + "MB。" +
          "安装包请走 " + API_PREFIX + "/artifact/parse-stream 流式上传。"
        );
        error.statusCode = 413;
        fail(error);
        return;
      }
      settled = true;
      cleanup();
      if (!chunks.length) return resolve({});
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        if (!text.trim()) return resolve({});
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          const err = new Error("请求体必须是 JSON 对象");
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch (error) {
        const err = new Error("请求体不是合法 JSON：" + error.message);
        err.statusCode = 400;
        reject(err);
      }
    };
    const onError = (error) => fail(error);
    const onClose = () => {
      if (!settled && !req.complete && !req.readableEnded) {
        const err = new Error("request aborted");
        err.statusCode = 400;
        fail(err);
      }
    };
    req.on("data", onData);
    req.once("end", onEnd);
    req.once("error", onError);
    req.once("close", onClose);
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
  const python = String(input.python || DEFAULTS.python || getDetectedPython());
  // 默认导出到本地版同一个目录：抓包/实测由本人做，报告往往两边都开，
  // 同一个 out 目录才不会出现「面板里导出的找不到」。
  const outDir = String(
    input.outDir || DEFAULTS.outDir || join(homedir(), ".privacy-compliance", "out"),
  );
  return { projectRoot, python, outDir };
}

function sanitizeHttpPayload(body) {
  const out = { ...(body || {}) };
  delete out.python;
  delete out.projectRoot;
  delete out.outDir;
  return out;
}

let exportQueue = Promise.resolve();
function withExportLock(fn) {
  const next = exportQueue.then(fn, fn);
  exportQueue = next.catch(() => {});
  return next;
}

/* ────────────────────────── Python 桥 ────────────────────────── */

/**
 * 跑一次 privacy_cli.py：请求 JSON 从 stdin 进，结果 JSON 从 stdout 出。
 * stdout 上的任何非 JSON 噪声都算故障——脚本约定日志只写 stderr。
 */
function wantsNdjson(req) {
  try {
    const u = new URL(req.url ?? "/", "http://localhost");
    if (u.searchParams.get("stream") === "1") return true;
  } catch {}
  return String(req.headers.accept || "").toLowerCase().includes("application/x-ndjson");
}

function attachStderrProgress(child, onProgress, errChunks) {
  const decoder = new StringDecoder("utf8");
  let rem = "";
  const emitLine = (line) => {
    if (line.startsWith("@@PROGRESS@@")) {
      if (onProgress) {
        try {
          const evt = JSON.parse(line.slice(12));
          onProgress(evt);
        } catch {}
      }
    } else if (line) {
      errChunks.push(Buffer.from(line + "\n", "utf8"));
    }
  };
  child.stderr.on("data", (chunk) => {
    const s = rem + decoder.write(chunk);
    const lines = s.split("\n");
    rem = lines.pop() || "";
    for (const line of lines) emitLine(line);
  });
  return () => {
    rem += decoder.end();
    if (rem) {
      emitLine(rem);
      rem = "";
    }
  };
}

function runCli(command, payload, cfg, { timeoutMs = 600000, onProgress = null, resForCancel = null } = {}) {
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
    let cancelledByClient = false;
    let killTimer = null;
    const onCloseCancel = () => {
      if (resForCancel && !resForCancel.writableEnded) {
        cancelledByClient = true;
        try { child.kill("SIGTERM"); } catch {}
        killTimer = setTimeout(() => {
          try { child.kill("SIGKILL"); } catch {}
        }, 1500);
        killTimer.unref?.();
      }
    };
    if (resForCancel) resForCancel.once("close", onCloseCancel);
    const finish = (value) => {
      if (settled) return;
      settled = true;
      if (killTimer) clearTimeout(killTimer);
      if (resForCancel) resForCancel.off("close", onCloseCancel);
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
    const flushErr = attachStderrProgress(child, onProgress, errChunks);
    child.on("error", (error) => {
      clearTimeout(timer);
      finish({ ok: false, error: "Python 进程出错：" + error.message, code: "spawn-failed" });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      flushErr();
      if (cancelledByClient) {
        finish({ ok: false, code: "cancelled", cancelled: true, error: "已取消" });
        return;
      }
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
const ALLOWED_UPLOAD_EXT = new Set([".docx", ".pdf", ".txt", ".md"]);

function persistUpload(fileName, base64) {
  const rawBase = basename(String(fileName || "policy.docx")).replace(/[\\/:*?"<>|]/g, "_");
  const ext = extname(rawBase).toLowerCase();
  if (!ALLOWED_UPLOAD_EXT.has(ext)) {
    const err = new Error("不支持的文件格式：" + (ext || "(无扩展名)"));
    err.statusCode = 400;
    throw err;
  }
  const stem = (basename(rawBase, ext) || "policy").slice(0, 40);
  const safeName = stem + ext;
  const raw = String(base64 || "").replace(/^data:[^,]*,/, "");
  const dir = join(tmpdir(), "dsh-privacy-compliance");
  mkdirSync(dir, { recursive: true });
  const target = join(dir, `${Date.now()}_${randomUUID().slice(0, 8)}_${safeName}`);
  writeFileSync(target, Buffer.from(raw, "base64"));
  return target;
}

function removeTempUpload(tempPath) {
  if (!tempPath) return;
  try {
    unlinkSync(tempPath);
  } catch {}
}

/**
 * Beta 包解析的开关状态。
 *
 * 早先这里只看插件配置与环境变量，于是有两个毛病：
 *   1. 用户在面板里切开关，另一侧（本地 Web 服务）看到的还是旧值；
 *   2. 路由按开关状态条件注册，切完必须重启插件才生效。
 * 现在状态落在 ~/.privacy-compliance/beta.json，由 Python 侧现读磁盘，
 * 两个宿主进程共享同一份，路由恒注册、请求时再判。
 *
 * 这里保留一层本地缓存只是为了顶栏渲染不必每次发请求；
 * 真正做准入判断的是 betaRefresh()，它每次都打后端。
 */
const BETA_TRUE = new Set(["1", "true", "yes", "on", "启用", "开"]);

function betaFromConfig(config = {}) {
  const raw = config?.betaPackageAnalysisEnabled;
  if (raw === undefined || raw === null || raw === "") {
    const env = process.env.BETA_PACKAGE_ANALYSIS_ENABLED;
    if (env === undefined || env === "") return false;
    return BETA_TRUE.has(String(env).trim().toLowerCase());
  }
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "number") return raw === 1;
  return BETA_TRUE.has(String(raw).trim().toLowerCase());
}

/** 向后兼容的同步读取：只在启动时给 UI 一个初值，不作为准入依据。 */
function betaEnabled(config = {}) {
  return betaFromConfig(config);
}

/**
 * 跑一次 Python 读/写 Beta 开关。cfg 走与主流程相同的 detectPython 路径，
 * 失败时如实返回 enabled:false 而不是抛错——开关读不出来就按关闭处理，
 * 不能让一个读不出状态的功能变成默认放行。
 */
async function betaState(config = {}, enabled) {
  const cfg = config || {};
  const req = enabled === undefined ? {} : { enabled };
  const result = await runCli("beta", req, cfg, { timeoutMs: 30000 });
  if (!result || result.ok === false) {
    return { ok: false, enabled: false, source: "unavailable",
             error: (result && result.error) || "beta state unavailable" };
  }
  return result;
}

function runBetaPython(script, payload, cfg, { onProgress = null, resForCancel = null } = {}) {
  // 带 AI 研判时要逐批走模型，几十项能跑几分钟；120s 会把好结果掐断。
  // 改成异步 spawn：不再受 spawnSync 默认 1 MiB maxBuffer（ENOBUFS）限制，也不阻塞事件循环。
  const timeout = payload && payload.useAi ? 600000 : 120000;
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(cfg.python || getDetectedPython(), ["-c", script], {
        cwd: cfg.projectRoot,
        env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (error) {
      resolve({ ok: false, error: String(error?.message || error), code: "spawn-failed" });
      return;
    }
    const outChunks = [];
    const errChunks = [];
    let settled = false;
    let cancelledByClient = false;
    let killTimer = null;
    const onCloseCancel = () => {
      if (resForCancel && !resForCancel.writableEnded) {
        cancelledByClient = true;
        try { child.kill("SIGTERM"); } catch {}
        killTimer = setTimeout(() => {
          try { child.kill("SIGKILL"); } catch {}
        }, 1500);
        killTimer.unref?.();
      }
    };
    if (resForCancel) resForCancel.once("close", onCloseCancel);
    const finish = (value) => {
      if (settled) return;
      settled = true;
      if (killTimer) clearTimeout(killTimer);
      if (resForCancel) resForCancel.off("close", onCloseCancel);
      clearTimeout(timer);
      resolve(value);
    };
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      finish({ ok: false, code: "timeout", error: "解析超时（超过 " + Math.round(timeout / 1000) + " 秒）" });
    }, timeout);
    timer.unref?.();
    child.stdout.on("data", (c) => outChunks.push(c));
    const flushErr = attachStderrProgress(child, onProgress, errChunks);
    child.on("error", (error) => finish({ ok: false, error: String(error?.message || error), code: "spawn-failed" }));
    child.on("close", () => {
      flushErr();
      if (cancelledByClient) {
        finish({ ok: false, code: "cancelled", cancelled: true, error: "已取消" });
        return;
      }
      const out = Buffer.concat(outChunks).toString("utf8").trim();
      const err = Buffer.concat(errChunks).toString("utf8").trim();
      if (!out) {
        finish({ ok: false, error: err || "beta parser returned no output", code: "empty-output" });
        return;
      }
      try {
        finish(JSON.parse(out));
      } catch (error) {
        finish({ ok: false, error: String(error?.message || error), code: "beta-failed" });
      }
    });
    try {
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(payload || {}), "utf8");
    } catch (error) {
      finish({ ok: false, error: String(error?.message || error), code: "stdin-failed" });
    }
  });
}

/**
 * 流式解析：把已经读到的帧头字节写进 Python 的 stdin，剩下的请求体直接 pipe 过去。
 * Node 侧不做缓冲，包再大也不占内存；不落盘，临时文件里不会出现客户安装包的副本。
 */
function runBetaStream(prefix, req, cfg, declared, { onProgress = null, resForCancel = null } = {}) {
  return new Promise((resolve) => {
    let child;
    try {
      const env = { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" };
      if (onProgress) env.PRIVACY_STREAM_PROGRESS = "1";
      child = spawn(cfg.python || getDetectedPython(), ["-c", BETA_STREAM_SCRIPT], {
        cwd: cfg.projectRoot,
        env,
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (error) {
      resolve({ ok: false, error: "无法启动 Python：" + error.message, code: "spawn-failed" });
      return;
    }
    const out = [];
    const err = [];
    let settled = false;
    let cancelledByClient = false;
    let killTimer = null;
    // 大包解压 + dex 扫描可能到分钟级；带 AI 研判时逐批走模型，留足时间。
    const timeout = 600000;
    const onCloseCancel = () => {
      if (resForCancel && !resForCancel.writableEnded) {
        cancelledByClient = true;
        try { child.kill("SIGTERM"); } catch {}
        killTimer = setTimeout(() => {
          try { child.kill("SIGKILL"); } catch {}
        }, 1500);
        killTimer.unref?.();
      }
    };
    if (resForCancel) resForCancel.once("close", onCloseCancel);
    const finish = (value) => {
      if (settled) return;
      settled = true;
      if (killTimer) clearTimeout(killTimer);
      if (resForCancel) resForCancel.off("close", onCloseCancel);
      clearTimeout(timer);
      resolve(value);
    };
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      finish({ ok: false, code: "timeout", error: "解析超时（超过 " + Math.round(timeout / 1000) + " 秒）" });
    }, timeout);
    timer.unref?.();
    child.stdout.on("data", (chunk) => out.push(chunk));
    const flushErr = attachStderrProgress(child, onProgress, err);
    child.on("error", (error) => finish({ ok: false, error: error.message, code: "spawn-failed" }));
    // 记账：声明长度与实际转发字节不一致 = 中途丢了块。宁可报错，也不能拿残包去解析。
    let forwarded = prefix.length;
    const onBodyData = (chunk) => { forwarded += chunk.length; };
    const onBodyError = (error) => {
      try { child.kill("SIGTERM"); } catch {}
      finish({ ok: false, code: "upload-failed", error: "上传中断：" + String(error?.message || error) });
    };
    req.on("data", onBodyData);
    req.once("error", onBodyError);
    child.on("close", () => {
      req.off("data", onBodyData);
      req.off("error", onBodyError);
      flushErr();
      if (cancelledByClient) {
        finish({ ok: false, code: "cancelled", cancelled: true, error: "已取消" });
        return;
      }
      const text = Buffer.concat(out).toString("utf8").trim();
      let parsed = null;
      if (text) {
        try { parsed = JSON.parse(text); } catch {}
      }
      if (parsed && (parsed.code === "too-large" || parsed.code === "bad-request")) {
        finish(parsed);
        return;
      }
      if (declared > 0 && forwarded !== declared) {
        finish({
          ok: false,
          code: "truncated",
          error: "上传不完整：声明 " + declared + " 字节，实际收到 " + forwarded + " 字节。请重新选择安装包再解析。",
        });
        return;
      }
      if (!text) {
        finish({
          ok: false,
          error: String(Buffer.concat(err).toString("utf8") || "beta parser returned no output").trim(),
          code: "empty-output",
        });
        return;
      }
      if (parsed !== null) {
        finish(parsed);
      } else {
        finish({ ok: false, error: "解析器输出不是合法 JSON", code: "bad-output" });
      }
    });
    child.stdin.on("error", () => {});
    child.stdin.write(prefix);
    if (req.readableEnded || (declared > 0 && prefix.length >= declared)) {
      child.stdin.end();
    } else {
      req.pipe(child.stdin);
    }
  });
}

// 与本地 Web 版走同一段逻辑（privacy_cli.cmd_artifact_parse），
// 否则同一个安装包在 DSH 面板和本地页面里会给出两套结果。
const BETA_PARSE_SCRIPT = `import json,os,sys
sys.path.insert(0, os.getcwd())
from scripts.privacy_cli import cmd_artifact_parse
p=json.load(sys.stdin)
req={k:v for k,v in p.items() if k not in ('projectRoot','python','outDir')}
try:
  print(json.dumps(cmd_artifact_parse(req), ensure_ascii=False))
except Exception as e:
  print(json.dumps({'ok':False,'error':str(e),'code':'parse-failed'}, ensure_ascii=False))`;

/**
 * 补跑包侧 AI 研判：政策与安装包的先后顺序不该影响交叉核对。
 * 与 cmd_artifact_ai 一一对应，payload 里带整个 artifact，所以沿用大包上限。
 */
const BETA_AI_SCRIPT = `import json,os,sys
sys.path.insert(0, os.getcwd())
from scripts.privacy_cli import cmd_artifact_ai, _emit_stderr_progress
p=json.load(sys.stdin)
sp=bool(p.pop('_streamProgress', False))
req={k:v for k,v in p.items() if k not in ('projectRoot','python','outDir')}
try:
  res=cmd_artifact_ai(req, progress_cb=_emit_stderr_progress if sp else None)
  print(json.dumps(res, ensure_ascii=False))
except Exception as e:
  print(json.dumps({'ok':False,'error':str(e),'code':'ai-failed'}, ensure_ascii=False))`;

/** 把请求体读完扔掉（回错之前必须先做完，否则浏览器拿到的是网络错误）。 */
function drainRequest(req, { maxBytes = ARTIFACT_MAX_BYTES * 2, maxMs = 120000 } = {}) {
  if (!req || req.readableEnded || req.destroyed) return Promise.resolve();
  return new Promise((done) => {
    let seen = 0;
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", finish);
      req.off("error", finish);
      req.off("close", finish);
      done();
    };
    const onData = (chunk) => {
      seen += chunk.length;
      if (seen > maxBytes) {
        try { req.destroy(); } catch {}
        finish();
      }
    };
    const timer = setTimeout(() => {
      try { req.destroy(); } catch {}
      finish();
    }, maxMs);
    req.on("data", onData);
    req.once("end", finish);
    req.once("error", finish);
    req.once("close", finish);
    req.resume();
  });
}

/**
 * 读流式请求的帧头：4 字节大端选项长度 + 选项 JSON。
 * 返回已经读到的全部字节（含帧头）；之后的字节交给调用方 pipe。
 */
function readFramedPrefix(req, maxOptionsBytes, declared = 0) {
  return new Promise((resolve, reject) => {
    if (!req || req.destroyed) {
      reject(new Error("request aborted"));
      return;
    }
    const chunks = [];
    let size = 0;
    let need = -1;
    let settled = false;
    const cleanup = () => {
      // 关键：必须先 pause 再摘监听，避免 flowing 模式下丢块。
      req.pause();
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("close", onClose);
    };
    const onData = (chunk) => {
      chunks.push(chunk);
      size += chunk.length;
      if (need < 0 && size >= 4) {
        need = 4 + Buffer.concat(chunks).subarray(0, 4).readUInt32BE(0);
        if (need - 4 > maxOptionsBytes) {
          settled = true;
          cleanup();
          reject(new Error("选项区超过 " + Math.round(maxOptionsBytes / 1048576) + "MB 上限"));
          return;
        }
        if (declared > 0 && need > declared) {
          settled = true;
          cleanup();
          reject(new Error("选项长度超出请求体总长度"));
          return;
        }
      }
      if (need > 0 && size >= need) {
        settled = true;
        cleanup();
        resolve({ prefix: Buffer.concat(chunks), headerBytes: need });
      }
    };
    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("请求体不完整：缺少帧头或选项区"));
    };
    const onError = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const onClose = () => {
      if (!settled && !req.complete && !req.readableEnded) {
        settled = true;
        cleanup();
        reject(new Error("request aborted"));
      }
    };
    req.on("data", onData);
    req.once("end", onEnd);
    req.once("error", onError);
    req.once("close", onClose);
  });
}

// 流式通路的解析入口：帧头里是选项 JSON，其后是安装包原始字节。
// 与 BETA_PARSE_SCRIPT 走同一个 cmd_artifact_parse，只是把字节直接递进去。
const BETA_STREAM_SCRIPT = `import json,os,struct,sys
sys.path.insert(0, os.getcwd())
from scripts.privacy_cli import cmd_artifact_parse, _emit_stderr_progress
MAX_RAW=600*1024*1024
buf=sys.stdin.buffer
head=buf.read(4)
if len(head)<4:
  print(json.dumps({'ok':False,'code':'bad-request','error':'缺少帧头（4 字节选项长度）'},ensure_ascii=False)); sys.exit(0)
n=struct.unpack('>I',head)[0]
if n>8*1024*1024:
  print(json.dumps({'ok':False,'code':'bad-request','error':'选项区超过 8MB 上限'},ensure_ascii=False)); sys.exit(0)
raw_opts=buf.read(n)
if len(raw_opts)<n:
  print(json.dumps({'ok':False,'code':'bad-request','error':'选项区不完整'},ensure_ascii=False)); sys.exit(0)
try:
  req=json.loads(raw_opts.decode('utf-8'))
except Exception as e:
  print(json.dumps({'ok':False,'code':'bad-request','error':'选项不是合法 JSON：%s'%e},ensure_ascii=False)); sys.exit(0)
if not isinstance(req,dict):
  print(json.dumps({'ok':False,'code':'bad-request','error':'选项必须是 JSON 对象'},ensure_ascii=False)); sys.exit(0)
sp=bool(req.pop('_streamProgress', False)) or os.environ.get('PRIVACY_STREAM_PROGRESS')=='1'
req={k:v for k,v in req.items() if k not in ('projectRoot','python','outDir')}
raw=buf.read(MAX_RAW+1)
if len(raw)>MAX_RAW:
  print(json.dumps({'ok':False,'code':'too-large','error':'安装包超过 600MB 上限，已拒绝解析'},ensure_ascii=False)); sys.exit(0)
try:
  print(json.dumps(cmd_artifact_parse(req,raw=raw,progress_cb=_emit_stderr_progress if sp else None),ensure_ascii=False))
except Exception as e:
  print(json.dumps({'ok':False,'error':str(e),'code':'parse-failed'},ensure_ascii=False))`;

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
        writeJson(res, Number(error?.statusCode) || 500, { ok: false, error: String(error?.message ?? error) });
      } catch {}
    }
  };

  const requirePost = (req, res) => {
    if (req.method !== "POST") {
      writeJson(res, 405, { ok: false, error: "只支持 POST" });
      return false;
    }
    return true;
  };

  const statusForResult = (result, notFoundAs404 = false) => {
    if (!result || result.ok !== false) return 200;
    if (result.code === "beta-disabled" || (notFoundAs404 && !result.project)) return 404;
    if (result.code === "too-large") return 413;
    return 400;
  };

  const requireGetOrHead = (req, res) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      writeJson(res, 405, { ok: false, error: "只支持 GET/HEAD" });
      return false;
    }
    return true;
  };

  const resolveRealWithParent = (p) => {
    const abs = resolvePath(p);
    try {
      return existsSync(abs) ? realpathSync(abs) : join(realpathSync(dirname(abs)), basename(abs));
    } catch {
      return abs;
    }
  };

  const probe = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
    const cfg = runtimeConfig({});
    const result = await runCli("probe", {}, cfg, { timeoutMs: 60000 });
    writeJson(res, 200, { ...result, config: cfg });
  });

  const policy = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const payload = sanitizeHttpPayload(body);
    let tempPath = "";
    if (body.fileBase64) {
      tempPath = persistUpload(body.fileName, body.fileBase64);
      payload.path = tempPath;
      delete payload.fileBase64;
    }
    try {
      const result = await runCli("policy", payload, cfg, { timeoutMs: 120000 });
      writeJson(res, statusForResult(result), result);
    } finally {
      removeTempUpload(tempPath);
    }
  });

  const analyze = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const payload = sanitizeHttpPayload(body);
    let tempPath = "";
    if (body.fileBase64) {
      tempPath = persistUpload(body.fileName, body.fileBase64);
      payload.path = tempPath;
      delete payload.fileBase64;
    }
    try {
      if (wantsNdjson(req)) {
        payload._streamProgress = true;
        res.writeHead(200, {
          "content-type": "application/x-ndjson; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
          "x-accel-buffering": "no",
        });
        const onProgress = (evt) => {
          if (!res.writableEnded) {
            try { res.write(JSON.stringify({ type: "progress", ...evt }) + "\n"); } catch {}
          }
        };
        const result = await runCli("analyze", payload, cfg, {
          timeoutMs: 900000,
          onProgress,
          resForCancel: res,
        });
        if (!res.writableEnded) {
          res.end(JSON.stringify({ type: "result", data: result }) + "\n");
        }
        return;
      }
      const result = await runCli("analyze", payload, cfg, { timeoutMs: 900000 });
      writeJson(res, statusForResult(result), result);
    } finally {
      removeTempUpload(tempPath);
    }
  });

  const exportRoute = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const payload = { ...sanitizeHttpPayload(body), outDir: cfg.outDir };
    const result = await withExportLock(() => runCli("export", payload, cfg, {
      timeoutMs: 300000,
    }));
    writeJson(res, statusForResult(result), result);
  });

  const download = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
    const url = new URL(req.url ?? "/", "http://localhost");
    const raw = url.searchParams.get("path") ?? "";
    if (!raw) {
      writeJson(res, 400, { ok: false, error: "缺少 path 参数" });
      return;
    }
    const candidate = resolvePath(raw);
    const targetApprox = resolveRealWithParent(candidate);
    const cfg = runtimeConfig({});
    const allowed = [resolveRealWithParent(cfg.outDir), resolveRealWithParent(join(cfg.projectRoot, "out"))];
    const inAllowedApprox = allowed.some((dir) => targetApprox.startsWith(dir + sep));
    if (!inAllowedApprox) {
      writeJson(res, 403, { ok: false, error: "只允许下载导出目录内的文件" });
      return;
    }
    const ext = extname(targetApprox).toLowerCase();
    if (ext !== ".docx" && ext !== ".xlsx") {
      writeJson(res, 403, { ok: false, error: "只允许下载 .docx / .xlsx 报告文件" });
      return;
    }
    if (!existsSync(candidate)) {
      writeJson(res, 404, { ok: false, error: "文件不存在：" + candidate });
      return;
    }
    let target;
    try {
      target = realpathSync(candidate);
    } catch {
      writeJson(res, 404, { ok: false, error: "文件不存在：" + candidate });
      return;
    }
    // 真实路径二次边界校验，防御软链逃逸
    const inAllowed = allowed.some((dir) => target.startsWith(dir + sep));
    if (!inAllowed) {
      writeJson(res, 403, { ok: false, error: "只允许下载导出目录内的文件" });
      return;
    }
    let st;
    try {
      st = statSync(target);
    } catch {
      writeJson(res, 404, { ok: false, error: "文件不存在：" + target });
      return;
    }
    if (!st.isFile()) {
      writeJson(res, 404, { ok: false, error: "目标不是普通文件：" + target });
      return;
    }
    const name = basename(target);
    const isDocx = name.toLowerCase().endsWith(".docx");
    res.writeHead(200, {
      "content-type": isDocx
        ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        : "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "content-length": String(st.size),
      "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(name)}`,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    res.end(readFileSync(target));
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
      "x-content-type-options": "nosniff",
    });
    res.end(readFileSync(full));
  }

  const uiApp = guard(async (req, res) => { if (!requireGetOrHead(req, res)) return; sendStatic(res, "app.js"); });
  const uiChrome = guard(async (req, res) => { if (!requireGetOrHead(req, res)) return; sendStatic(res, "chrome.js"); });
  const uiStyle = guard(async (req, res) => { if (!requireGetOrHead(req, res)) return; sendStatic(res, "style.css"); });

  const uiIndex = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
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
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-cache",
      "x-content-type-options": "nosniff",
    });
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
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("upload", sanitizeHttpPayload(body), cfg, { timeoutMs: 180000 });
    writeJson(res, statusForResult(result), result);
  });

  const testModel = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("test_model", sanitizeHttpPayload(body), cfg, { timeoutMs: 90000 });
    writeJson(res, statusForResult(result), result);
  });

  const listModels = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("list_models", sanitizeHttpPayload(body), cfg, { timeoutMs: 60000 });
    writeJson(res, 200, result);
  });

  const projectSave = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("project_save", sanitizeHttpPayload(body), cfg, { timeoutMs: 60000 });
    writeJson(res, statusForResult(result), result);
  });

  const projectDelete = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("project_delete", sanitizeHttpPayload(body), cfg, { timeoutMs: 60000 });
    writeJson(res, statusForResult(result), result);
  });

  const projectBatchDelete = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("project_batch_delete", sanitizeHttpPayload(body), cfg, { timeoutMs: 60000 });
    writeJson(res, statusForResult(result), result);
  });

  const projectBatchMove = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("project_batch_move", sanitizeHttpPayload(body), cfg, { timeoutMs: 60000 });
    writeJson(res, statusForResult(result), result);
  });

  const projects = guard(async (req, res) => {
    if (req.method === "POST") {
      return projectSave(req, res);
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      writeJson(res, 405, { ok: false, error: "只支持 GET/POST" });
      return;
    }
    const url = new URL(req.url ?? "/", "http://localhost");
    const id = (url.searchParams.get("id") ?? "").trim();
    const cfg = runtimeConfig({});
    const result = await runCli(id ? "project_get" : "projects", id ? { id } : {}, cfg, {
      timeoutMs: 60000,
    });
    writeJson(res, statusForResult(result, Boolean(id)), result);
  });

  // 第三方 SDK 清单网址：模型不能上网，由本机把网页抓成纯文本再交给模型。
  const fetchUrl = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const result = await runCli("fetch_url", sanitizeHttpPayload(body), cfg, { timeoutMs: 45000 });
    writeJson(res, statusForResult(result), result);
  });

  // 主动探测政策内含 SDK / 应用链接并拉取对端内容摘要。
  const probeLinks = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = await readBody(req);
    const cfg = runtimeConfig({});
    const payload = sanitizeHttpPayload(body);
    let tempPath = "";
    if (body.fileBase64) {
      tempPath = persistUpload(body.fileName, body.fileBase64);
      payload.path = tempPath;
      delete payload.fileBase64;
    }
    try {
      const result = await runCli("probe_links", payload, cfg, { timeoutMs: 90000 });
      writeJson(res, statusForResult(result), result);
    } finally {
      removeTempUpload(tempPath);
    }
  });

  /**
   * 安装包流式解析：POST 原始字节，帧格式 = 4 字节大端选项长度 + 选项 JSON + 文件字节。
   * 与 /artifact/parse 同一个解析器、同一个 Beta 开关判定，只是不过 base64。
   */
  const artifactStream = guard(async (req, res) => {
    if (req.method !== "POST") {
      writeJson(res, 405, { ok: false, error: "只支持 POST" });
      return;
    }
    const cfg = runtimeConfig({});
    const state = await betaState(cfg);
    if (!state.enabled) {
      await drainRequest(req);
      writeJson(res, 404, {
        ok: false, code: "beta-disabled",
        error: "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关",
        enabled: false, source: state.source,
      });
      return;
    }
    const hasLen = req.headers["content-length"] !== undefined;
    const declared = hasLen ? Number(req.headers["content-length"]) : 0;
    if (hasLen && (!Number.isFinite(declared) || declared < 4)) {
      await drainRequest(req);
      writeJson(res, 400, {
        ok: false, code: "bad-request",
        error: "缺少帧头或 Content-Length 非法",
      });
      return;
    }
    if (declared > ARTIFACT_MAX_BYTES + ARTIFACT_OPTIONS_MAX + 4) {
      await drainRequest(req);
      writeJson(res, 413, {
        ok: false, code: "too-large",
        error: "安装包超过 " + Math.round(ARTIFACT_MAX_BYTES / 1048576) + "MB 上限，已拒绝解析",
      });
      return;
    }
    let framed;
    try {
      framed = await readFramedPrefix(req, ARTIFACT_OPTIONS_MAX, declared);
    } catch (error) {
      await drainRequest(req);
      writeJson(res, 400, { ok: false, code: "bad-request", error: String(error?.message ?? error) });
      return;
    }
    const { prefix, headerBytes } = framed;
    if (declared > 0 && declared - headerBytes > ARTIFACT_MAX_BYTES) {
      await drainRequest(req);
      writeJson(res, 413, {
        ok: false, code: "too-large",
        error: "安装包超过 " + Math.round(ARTIFACT_MAX_BYTES / 1048576) + "MB 上限，已拒绝解析",
      });
      return;
    }
    if (wantsNdjson(req)) {
      res.writeHead(200, {
        "content-type": "application/x-ndjson; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-accel-buffering": "no",
      });
      const onProgress = (evt) => {
        if (!res.writableEnded) {
          try { res.write(JSON.stringify({ type: "progress", ...evt }) + "\n"); } catch {}
        }
      };
      const result = await runBetaStream(prefix, req, cfg, declared, {
        onProgress,
        resForCancel: res,
      });
      if (!req.readableEnded && !req.destroyed) await drainRequest(req);
      if (!res.writableEnded) {
        res.end(JSON.stringify({ type: "result", data: result }) + "\n");
      }
      return;
    }
    const result = await runBetaStream(prefix, req, cfg, declared);
    if (!req.readableEnded && !req.destroyed) await drainRequest(req);
    const status = result && result.code === "too-large"
      ? 413
      : (result && (result.code === "bad-request" || result.code === "truncated") ? 400 : statusForResult(result));
    writeJson(res, status, result);
  });

  const betaParse = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    // 准入判断放在请求里而不是注册时：用户切开关立刻生效，不用重启插件。
    const cfg = runtimeConfig({});
    const state = await betaState(cfg);
    if (!state.enabled) {
      writeJson(res, 404, {
        ok: false, code: "beta-disabled",
        error: "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关",
        enabled: false, source: state.source,
      });
      return;
    }
    const body = sanitizeHttpPayload(await readBody(req, ARTIFACT_JSON_LIMIT));
    if (!body.path && !body.dataBase64) {
      writeJson(res, 400, { ok: false, error: "path or dataBase64 is required" });
      return;
    }
    const result = await runBetaPython(BETA_PARSE_SCRIPT, body, cfg);
    writeJson(res, statusForResult(result), result);
  });

  const artifactAi = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const cfg = runtimeConfig({});
    const state = await betaState(cfg);
    if (!state.enabled) {
      writeJson(res, 404, {
        ok: false, code: "beta-disabled",
        error: "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关",
        enabled: false, source: state.source,
      });
      return;
    }
    const body = sanitizeHttpPayload(await readBody(req, ARTIFACT_JSON_LIMIT));
    if (!body.artifact) {
      writeJson(res, 400, { ok: false, error: "artifact is required" });
      return;
    }
    // 这条路由必然要跑模型，借 useAi 标记拿到 runBetaPython 的长超时（600s）；
    // cmd_artifact_ai 本身不看这个字段。
    if (wantsNdjson(req)) {
      res.writeHead(200, {
        "content-type": "application/x-ndjson; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-accel-buffering": "no",
      });
      const onProgress = (evt) => {
        if (!res.writableEnded) {
          try { res.write(JSON.stringify({ type: "progress", ...evt }) + "\n"); } catch {}
        }
      };
      const result = await runBetaPython(
        BETA_AI_SCRIPT,
        { ...body, useAi: true, _streamProgress: true },
        cfg,
        { onProgress, resForCancel: res },
      );
      if (!res.writableEnded) {
        res.end(JSON.stringify({ type: "result", data: result }) + "\n");
      }
      return;
    }
    const result = await runBetaPython(BETA_AI_SCRIPT, { ...body, useAi: true }, cfg);
    writeJson(res, statusForResult(result), result);
  });

  const betaRoute = guard(async (req, res) => {
    const cfg = runtimeConfig({});
    if (req.method === "POST") {
      const body = await readBody(req) || {};
      if (!("enabled" in body)) {
        writeJson(res, 200, await betaState(cfg));
        return;
      }
      writeJson(res, 200, await betaState(cfg, body.enabled));
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      writeJson(res, 405, { ok: false, error: "只支持 GET/POST" });
      return;
    }
    writeJson(res, 200, await betaState(cfg));
  });

  const templatesRoute = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
    const url = new URL(req.url ?? "/", "http://localhost");
    const id = (url.searchParams.get("id") ?? "").trim();
    const builtin = (url.searchParams.get("builtin") ?? "").trim();
    const cfg = runtimeConfig({});
    if (id) {
      const result = await runCli("template_get", { id }, cfg, { timeoutMs: 30000 });
      writeJson(res, statusForResult(result, true), result);
      return;
    }
    if (builtin) {
      const result = await runCli("template_get", { builtin }, cfg, { timeoutMs: 30000 });
      writeJson(res, statusForResult(result), result);
      return;
    }
    const result = await runCli("templates", {}, cfg, { timeoutMs: 30000 });
    writeJson(res, statusForResult(result), result);
  });

  const templateSave = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = sanitizeHttpPayload(await readBody(req));
    const cfg = runtimeConfig({});
    const result = await runCli("template_save", body, cfg, { timeoutMs: 60000 });
    writeJson(res, result?.code === "not-found" ? 404 : statusForResult(result), result);
  });

  const templateDelete = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = sanitizeHttpPayload(await readBody(req));
    const cfg = runtimeConfig({});
    const result = await runCli("template_delete", body, cfg, { timeoutMs: 30000 });
    writeJson(res, statusForResult(result), result);
  });

  const templateBaseSave = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = sanitizeHttpPayload(await readBody(req));
    const cfg = runtimeConfig({});
    const result = await runCli("template_base_save", body, cfg, { timeoutMs: 30000 });
    writeJson(res, result?.code === "not-found" ? 404 : statusForResult(result), result);
  });

  const templateBaseDelete = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = sanitizeHttpPayload(await readBody(req));
    const cfg = runtimeConfig({});
    const result = await runCli("template_base_delete", body, cfg, { timeoutMs: 30000 });
    writeJson(res, statusForResult(result), result);
  });

  const templateUploadFile = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = sanitizeHttpPayload(await readBody(req));
    const cfg = runtimeConfig({});
    const result = await runCli("template_upload_file", body, cfg, { timeoutMs: 120000 });
    writeJson(res, result?.code === "not-found" ? 404 : statusForResult(result), result);
  });

  const templateResetFile = guard(async (req, res) => {
    if (!requirePost(req, res)) return;
    const body = sanitizeHttpPayload(await readBody(req));
    const cfg = runtimeConfig({});
    const result = await runCli("template_reset_file", body, cfg, { timeoutMs: 30000 });
    writeJson(res, result?.code === "not-found" ? 404 : statusForResult(result), result);
  });

  const templateDownload = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
    const url = new URL(req.url ?? "/", "http://localhost");
    const id = (url.searchParams.get("id") ?? "").trim();
    const platform = (url.searchParams.get("platform") ?? "").trim();
    const kind = (url.searchParams.get("kind") ?? "docx").trim().toLowerCase();
    const cfg = runtimeConfig({});
    const result = await runCli("template_export", { id, platform, kind }, cfg, { timeoutMs: 30000 });
    if (!result || result.ok === false) {
      const code = result?.code === "not-found" ? 404 : (result?.code === "forbidden" ? 403 : 400);
      writeJson(res, code, result || { ok: false, error: "导出模板失败" });
      return;
    }
    const fn = result.fileName || `template.${kind}`;
    if (result.kind === "json") {
      const buf = Buffer.from(JSON.stringify(result.data || {}, null, 1), "utf8");
      res.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "content-length": String(buf.length),
        "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(fn)}`,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      if (req.method === "HEAD") { res.end(); return; }
      res.end(buf);
      return;
    }
    const p = result.path || "";
    if (!p || !existsSync(p)) {
      writeJson(res, 404, { ok: false, error: "模板文件不存在" });
      return;
    }
    const buf = readFileSync(p);
    res.writeHead(200, {
      "content-type": kind === "docx"
        ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        : "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "content-length": String(buf.length),
      "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(fn)}`,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    if (req.method === "HEAD") { res.end(); return; }
    res.end(buf);
  });

  const checkUpdate = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
    const url = new URL(req.url ?? "/", "http://localhost");
    const forceRaw = (url.searchParams.get("force") ?? "").trim().toLowerCase();
    const force = forceRaw === "1" || forceRaw === "true" || forceRaw === "yes";
    const cfg = runtimeConfig({});
    const result = await runCli("check_update", { force }, cfg, { timeoutMs: 15000 });
    writeJson(res, 200, result);
  });

  const health = guard(async (req, res) => {
    if (!requireGetOrHead(req, res)) return;
    // 面板里嵌的是本地版界面，它读 python / outDir / providers 来填顶栏与下拉;
    // 这里必须回同一份形状，否则界面上会显示 undefined。
    const cfg = runtimeConfig({});
    const pubDefaults = { ...DEFAULTS, python: DEFAULTS.python || getDetectedPython() };
    const info = await runCli("health", { outDir: cfg.outDir }, cfg, { timeoutMs: 30000 });
    if (!info.ok) {
      writeJson(res, 200, { ok: false, error: info.error, config: cfg, defaults: pubDefaults });
      return;
    }
    writeJson(res, 200, { ...info, plugin: PLUGIN_NAME, config: cfg, defaults: pubDefaults });
  });

  return [
    { kind: "exact", path: `${API_PREFIX}/health`, handler: health },
    { kind: "exact", path: `${API_PREFIX}/check-update`, handler: checkUpdate },
    // 这两条恒注册：开关状态在 handler 内部判定，切完立即生效。
    { kind: "exact", path: `${API_PREFIX}/beta`, handler: betaRoute },
    { kind: "exact", path: `${API_PREFIX}/artifact/parse`, handler: betaParse },
    { kind: "exact", path: `${API_PREFIX}/artifact/parse-stream`, handler: artifactStream },
    { kind: "exact", path: `${API_PREFIX}/artifact/ai`, handler: artifactAi },
    { kind: "exact", path: `${API_PREFIX}/probe`, handler: probe },
    { kind: "exact", path: `${API_PREFIX}/policy`, handler: policy },
    { kind: "exact", path: `${API_PREFIX}/analyze`, handler: analyze },
    { kind: "exact", path: `${API_PREFIX}/export`, handler: exportRoute },
    { kind: "exact", path: `${API_PREFIX}/download`, handler: download },
    { kind: "exact", path: `${API_PREFIX}/upload`, handler: uploadRoute },
    { kind: "exact", path: `${API_PREFIX}/test-model`, handler: testModel },
    { kind: "exact", path: `${API_PREFIX}/models`, handler: listModels },
    { kind: "exact", path: `${API_PREFIX}/fetch-url`, handler: fetchUrl },
    { kind: "exact", path: `${API_PREFIX}/probe-links`, handler: probeLinks },
    { kind: "exact", path: `${API_PREFIX}/projects`, handler: projects },
    { kind: "exact", path: `${API_PREFIX}/projects/save`, handler: projectSave },
    { kind: "exact", path: `${API_PREFIX}/projects/delete`, handler: projectDelete },
    { kind: "exact", path: `${API_PREFIX}/projects/batch-delete`, handler: projectBatchDelete },
    { kind: "exact", path: `${API_PREFIX}/projects/batch-move`, handler: projectBatchMove },
    { kind: "exact", path: `${API_PREFIX}/templates`, handler: templatesRoute },
    { kind: "exact", path: `${API_PREFIX}/templates/download`, handler: templateDownload },
    { kind: "exact", path: `${API_PREFIX}/templates/save`, handler: templateSave },
    { kind: "exact", path: `${API_PREFIX}/templates/delete`, handler: templateDelete },
    { kind: "exact", path: `${API_PREFIX}/templates/base-save`, handler: templateBaseSave },
    { kind: "exact", path: `${API_PREFIX}/templates/base-delete`, handler: templateBaseDelete },
    { kind: "exact", path: `${API_PREFIX}/templates/upload-file`, handler: templateUploadFile },
    { kind: "exact", path: `${API_PREFIX}/templates/reset-file`, handler: templateResetFile },
    { kind: "exact", path: `${API_PREFIX}/ui`, handler: uiIndex },
    { kind: "exact", path: `${API_PREFIX}/ui/`, handler: uiIndex },
    { kind: "exact", path: `${API_PREFIX}/ui/app.js`, handler: uiApp },
    { kind: "exact", path: `${API_PREFIX}/ui/chrome.js`, handler: uiChrome },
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
    `政策：${result.policy?.name || "未命名"}（${result.policy?.chars ?? result.policy?.n_chars ?? 0} 字）`,
    `合计 ${st.total} 项：符合 ${st.conform}、不符合 ${st.nonconform}、待核实 ${st.pending}、不适用 ${st.na ?? 0}`,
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

function summarizeBeta(value, limit = 15) {
  if (!value || value.ok === false) {
    return "包解析失败：" + (value?.error || "未知错误");
  }
  const ident = value.bundleId || value.manifest?.package || value.appId || "";
  const ver = value.versionFull || value.versionName || value.manifest?.versionName || "";
  const perms = (value.manifest?.permissions || []).length;
  const sdks = (value.detectedSdks || value.sdks || []).length;
  const st = value.judgeStats || {};
  const lines = [
    `格式：${value.format || "未知"}　口径：${value.platform || "未知"}`,
    ident ? `标识：${ident}${ver ? "　版本：" + ver : ""}` : (ver ? `版本：${ver}` : ""),
    `权限：${perms} 项　SDK/框架：${sdks || (value.thirdPartyFrameworks || []).length} 个`,
    `命中待核实检测项：${st.total ?? (value.findings || []).length} 项` + (st.suspectedNonconform ? `（倾向不符合 ${st.suspectedNonconform} 项）` : ""),
  ].filter(Boolean);
  if (value.ai?.used) {
    lines.push(`AI 研判：已启用（${value.ai.aiJudged ?? 0} 项）`);
  }
  const findings = value.findings || [];
  if (findings.length) {
    lines.push("", `重点证据（前 ${Math.min(limit, findings.length)}/${findings.length} 项）：`);
    for (const f of findings.slice(0, limit)) {
      const aiPart = f.aiConclusion ? ` / AI建议：${f.aiConclusion}` : "";
      lines.push(`- ${f.no} ${f.title || ""}（${f.suggested || "需实测"}${aiPart}）`);
    }
    if (findings.length > limit) lines.push(`- 其余 ${findings.length - limit} 项见完整结果`);
  }
  if (value.aiNote) lines.push("", value.aiNote);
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

  const listModelsTool = {
    name: "privacy_compliance_list_models",
    description:
      "查询某个模型服务商当前可用的模型列表（问它的 /models 接口），供用户挑选。拉不到时退回内置预置列表，任何情况下都不会报错中断。返回 models 数组与 source（remote=服务商真实返回 / preset=预置兜底 / empty=都没有）。",
    parameters: {
      type: "object",
      additionalProperties: false,
      properties: {
        provider: {
          type: "string",
          description:
            "服务商 id：deepseek/openai/moonshot/dashscope/zhipu/siliconflow/ollama/custom。只用来取预置 baseUrl 与兜底模型名。",
        },
        baseUrl: {
          type: "string",
          description: "接口地址；省略则用该 provider 的预置 baseUrl。",
        },
        apiKey: { type: "string", description: "服务商 API Key（多数服务商列模型也需要鉴权）。" },
        ...commonParams,
      },
    },
    output: {
      schema: { type: "object", additionalProperties: true },
      render(_args, value) {
        const models = value?.models || [];
        const src = value?.source === "remote" ? "服务商实时返回" : value?.source === "preset" ? "预置兜底" : "无";
        const lines = [`来源：${src}　模型数：${models.length}`];
        if (value?.note) lines.push(value.note);
        if (value?.error) lines.push("原因：" + value.error);
        if (models.length) lines.push("", models.map((m) => "· " + m).join("\n"));
        return textBlocks(lines.join("\n"));
      },
    },
    async execute(args) {
      const cfg = runtimeConfig(args || {});
      const payload = { ...(args || {}) };
      delete payload.projectRoot;
      delete payload.python;
      return runCli("list_models", payload, cfg, { timeoutMs: 60000 });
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
      "对一份公众号/生活号/小程序/App 的隐私政策做逐项个人信息合规检测。可传本地文件路径或政策正文。platform 取 weixin/gzghao/zhifubao/miniapp/harmony/android/ios 七种口径之一（Android 与 iOS 规则库措辞不同，必须分开选）。返回逐项结论、统计、以及哪些项必须由人工实测/抓包才能定案。",
    parameters: {
      type: "object",
      additionalProperties: false,
      properties: {
        platform: {
          type: "string",
          enum: ["weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios"],
          description: "平台口径：weixin=微信服务号（97 项）、gzghao=微信公众号（97 项）、zhifubao=支付宝生活号（97 项）、miniapp=微信小程序（182 项）、harmony=鸿蒙元服务（182 项）、android=Android 应用（184 项）、ios=iOS 应用（184 项）。Android 与 iOS 的规则库措辞不同（设备标识 / 相册与短信替代方案），必须按被测端选。默认 weixin。",
        },
        path: { type: "string", description: "隐私政策文件路径（docx/txt/md/pdf）。" },
        text: { type: "string", description: "或直接给政策正文纯文本。" },
        name: { type: "string", description: "政策名称，用于报告标题。" },
        productName: { type: "string", description: "检测对象名称。" },
        appType: { type: "string", description: "服务/应用类型描述（如「手机银行」「金融营销」），用于 5.3.1.4/5.3.1.5 互斥判定。" },
        serviceType: { type: "string", enum: ["auto", "standard", "nonstandard"], description: "强制指定服务类型：auto（默认）/ standard / nonstandard。" },
        sdkText: { type: "string", description: "第三方 SDK 清单纯文本（每行一个），用于逐项披露核对与 AI 上下文。" },
        useAi: {
          type: "boolean",
          description: "是否用模型做语义研判（需 apiKey + baseUrl，任意 OpenAI 兼容服务商）。不填则只用本地关键词规则。",
        },
        probeLinks: {
          type: "boolean",
          description: "是否主动联网探测政策内含的 SDK/应用链接可达性，并拉取对端隐私政策/SDK 清单摘要辅助研判。默认 false。",
        },
        apiKey: { type: "string", description: "服务商 API Key；useAi=true 时必填。" },
        baseUrl: {
          type: "string",
          description:
            "接口地址（OpenAI 兼容，到 /v1 为止）。默认 https://api.deepseek.com。用其他服务商（Kimi/通义/智谱/硅基流动/本地 Ollama 等）时填对应的 baseUrl。",
        },
        model: {
          type: "string",
          description:
            "模型名。留空则按 baseUrl 用该服务商的快速档（DeepSeek→deepseek-chat、通义→qwen-turbo…）。可用 privacy_compliance_list_models 先查该服务商当前有哪些模型可选。",
        },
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
        platform: {
          type: "string",
          enum: ["weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios"],
          description: "平台口径；Android 与 iOS 必须分开选（规则库措辞不同）。默认 weixin。",
        },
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
        includePkgAppendix: { type: "boolean", description: "是否附带《附录：代码侧静态证据核查清单》（需同时传 artifact）。默认 false。" },
        artifact: { type: "object", additionalProperties: true, description: "可选：beta_package_analysis_parse 返回的包解析结果，用于生成静态证据核查附录。" },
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
      return withExportLock(() => runCli("export", payload, cfg, { timeoutMs: 300000 }));
    },
  };

  const betaTool = {
    name: "beta_package_analysis_parse",
    description: "Beta：解析 APK / IPA / 鸿蒙 HAP·HSP / 微信小程序 WXAPKG 安装包，输出包名、版本、软件大小、签名证书主题、权限、组件、调用阶段/调用链与第三方 SDK 指纹等包内事实，并映射到当前平台的检测项，列出该去抓包实测的清单。结论一律「待核实」——静态解析只能证明「声明了什么」，证明不了「运行时有没有这么干」。传 useAi=true 可让模型基于这些包内事实逐项给出建议结论、引用依据，并说明还缺什么、该抓什么包。需要在设置里先打开「Beta 包解析」开关。签名信息的 sigValid 恒为 null：本工具不验签，有效性请用 apksigner/codesign 判定。",
    parameters: { type: "object", additionalProperties: false, properties: {
      path: { type: "string", description: "安装包本地路径（.apk / .ipa / .hap / .hsp / .wxapkg / .wxa / 分包目录或 .zip）。" },
      dataBase64: { type: "string", description: "安装包 base64，与 path 二选一。" },
      name: { type: "string", description: "展示用的包名/文件名。" },
      platform: { type: "string", enum: ["android", "ios", "harmony", "miniapp"], description: "按哪个口径映射检测项。省略则按包格式自动推断（apk→android、ipa→ios、hap→harmony、wxapkg→miniapp）。" },
      policy: { type: "string", description: "隐私政策正文。给了就把「包内检出的第三方 SDK」和「政策里有没有披露它」交叉核对，对没披露的项倾向判不符合；不给则全为待实测。" },
      standard: { type: "string", enum: ["strict", "lenient"], description: "判定口径，与政策分析一致。默认 strict。" },
      useAi: { type: "boolean", description: "true = 让模型结合权限、Manifest 配置、敏感 API 引用、SDK 指纹、iOS 用途说明逐项研判，给出建议结论与依据。需要 apiKey，耗时数分钟。" },
      apiKey: { type: "string", description: "服务商 API Key；useAi=true 时必填。" },
      baseUrl: { type: "string", description: "接口地址，默认 https://api.deepseek.com" },
      model: { type: "string", description: "模型名。留空则按 baseUrl 用该服务商的快速档。" },
      sdkText: { type: "string", description: "第三方 SDK 清单纯文本（每行一个）。" },
      wxid: { type: "string", description: "仅 PC 微信 V1MMWX 加密小程序包离线解密时传入小程序 AppID（如 wx...）。" },
      probeLinks: { type: "boolean", description: "是否联网核验政策内含的 SDK/应用链接。默认 false。" },
      reportStandard: { type: "string", description: "报告判定要求摘录（如检测依据/判定标准原文）。给了模型会按这套要求判，而不是凭通用经验。" },
      ...commonParams,
    } },
    output: { schema: { type: "object", additionalProperties: true }, render(_args, value) { return textBlocks(summarizeBeta(value)); } },
    async execute(args) {
      const cfg = runtimeConfig(args || {});
      // 同样在调用时判开关，而不是在注册时——开关状态变了立刻生效。
      const state = await betaState(cfg);
      if (!state.enabled) {
        return { ok: false, code: "beta-disabled", enabled: false,
                 error: "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关" };
      }
      const payload = { ...(args || {}) };
      delete payload.projectRoot;
      delete payload.python;
      const out = await runBetaPython(BETA_PARSE_SCRIPT, payload, cfg);
      // AI 结论是「建议」，必须在返回值里明说，否则调用方容易直接当结论写进报告。
      if (out && out.ai && out.ai.used) {
        out.aiNote = "ai 字段中的 conclusion 为模型建议，须经检测人确认（抓包/实测）后才能写入报告结论。";
      }
      return out;
    },
  };

  const betaFlagTool = {
    name: "beta_package_analysis_config",
    description: "读 / 写 Beta 包解析开关。不带 enabled 参数=只查当前状态；带 enabled=true/false=设置。开关状态本机共享，DSH 插件与本地 Web 服务看到的是同一个。",
    parameters: { type: "object", additionalProperties: false, properties: {
      enabled: { type: "boolean", description: "省略即只查询，不修改。" },
      ...commonParams,
    } },
    output: { schema: { type: "object", additionalProperties: true }, render(_args, value) {
      if (!value || value.ok === false) return textBlocks("读取开关失败：" + (value?.error ?? "未知错误"));
      return textBlocks(value.enabled ? "Beta 包解析：已开启" : "Beta 包解析：已关闭");
    } },
    async execute(args) {
      const cfg = runtimeConfig(args || {});
      return betaState(cfg, (args || {}).enabled);
    },
  };

  // 两个 beta 工具恒注册：未开启时工具自己回 beta-disabled，
  // 这样模型能直接告诉用户去开开关，而不是发现工具凭空不存在。
  const disposers = [probeTool, analyzeTool, exportTool, listModelsTool, betaTool, betaFlagTool].map((tool) => {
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
  if (config?.outDir) DEFAULTS.outDir = String(config.outDir);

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
