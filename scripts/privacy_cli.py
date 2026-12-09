# -*- coding: utf-8 -*-
"""命令行入口：给 DSH Web 插件的 Host 半（Node）调用，JSON in / JSON out。

每次调用都是一次性进程：Node 用 subprocess 把请求 JSON 写进 stdin，
本脚本处理完把响应 JSON 写到 stdout（UTF-8）。日志一律写 stderr，
避免污染 stdout 的 JSON。

子命令
------
policy  解析隐私政策文件或裸文本       → 结构化摘要
analyze 政策 + 规则引擎（+ 可选 AI）   → 97 项判定 + 统计 + 待办清单
export  判定结果 → docx 报告 + xlsx 汇总表
probe   环境自检（模板/数据/Python 库）→ 供插件启动时展示健康状态
"""
import argparse
import io
import json
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from privacy_compliance import engine as engine_mod  # noqa: E402
from privacy_compliance import assist, onsite, dates  # noqa: E402
from privacy_compliance.model import Finding, CONFORM, NONCONFORM, PENDING  # noqa: E402
from privacy_compliance.policy import load_policy  # noqa: E402


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------

def _read_stdin_json():
    raw = sys.stdin.buffer.read()
    if not raw:
        return {}
    return json.loads(raw.decode("utf-8"))


def _emit(obj):
    """把响应写成 UTF-8 JSON。ensure_ascii=False 保证中文可读。"""
    data = json.dumps(obj, ensure_ascii=False)
    sys.stdout.buffer.write(data.encode("utf-8"))
    sys.stdout.buffer.flush()


def _log(*args):
    print(*args, file=sys.stderr)


def _fail(msg, *, code="error", detail=None):
    """顶层用法：直接告诉 Node 进程失败并给退出码。"""
    _emit(_err(msg, code=code, detail=detail))
    return 1


def _err(msg, *, code="error", detail=None):
    """命令内部用法：把失败当普通结果返回（本地版 Web 服务还要读它）。"""
    return {"ok": False, "error": msg, "code": code, "detail": detail}


# ---------------------------------------------------------------------------
# 把请求里的 policy 变成 Policy 对象
# ---------------------------------------------------------------------------

def _policy_from_request(req):
    """请求可以给 text（裸文本），也可以给 path（本地文件）。"""
    text = (req.get("text") or "").strip()
    path = (req.get("path") or "").strip()
    if path:
        if not os.path.exists(path):
            raise FileNotFoundError("政策文件不存在：" + path)
        return load_policy(path)
    if not text:
        raise ValueError("缺少政策内容：请提供 text 或 path")
    return _policy_from_text(text, req.get("name") or "")


def _policy_from_text(text, name=""):
    """裸文本伪装成 Policy：绕过 load_policy 的文件依赖，但仍做章节切分。"""
    from privacy_compliance.policy import Policy, _split_sections, _norm
    p = Policy(path="", name=name or "隐私政策")
    p.full_text = text
    p.n_chars = len(_norm(text))
    p.paragraphs = [x.strip() for x in text.split("\n") if x.strip()]
    p.sections, p.headings = _split_sections(p.paragraphs, False, [])
    p.has_heading_styles = False
    return p


def _policy_summary(p):
    d = p.summary()
    d["headings"] = p.headings[:60]
    d["sections"] = [s.heading for s in p.sections][:60]
    d["preview"] = p.full_text[:1200]
    return d


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------

def cmd_analyze(req):
    platform = req.get("platform") or "weixin"
    policy = _policy_from_request(req)
    rules = engine_mod.load_rules(platform)
    rules_by_no = {r.no: r for r in rules}

    # 第三方 SDK 清单：操作者贴进来（或由 fetch_url 抓回来）的清单，作为 AI 研判的上下文，
    # 并在规则层逐个核对隐私政策有没有提到。
    sdk_text = req.get("sdkText") or ""
    sdk_brief = ""
    sdks = []
    try:
        from privacy_compliance import sdk as sdk_mod
        sdks = sdk_mod.parse(sdk_text)
        sdk_brief = sdk_mod.brief(sdks)
    except Exception as exc:
        _log("[analyze] SDK 清单解析失败：", exc)

    # 判定口径：strict（默认，正式报告口径）/ lenient（只报"完全没提"与"自相矛盾"）
    standard = engine_mod.normalize_standard(req.get("standard"))

    # 1) 规则引擎初判（纯本地，瞬时）
    findings = engine_mod.analyze(policy, platform, standard)
    ai_meta = {"used": False, "reason": ""}

    # 2) 可选 AI 语义研判
    if req.get("useAi"):
        api_key = (req.get("apiKey") or "").strip()
        if not api_key:
            ai_meta = {"used": False, "reason": "未提供 DeepSeek API Key，已仅使用规则引擎"}
        else:
            try:
                from privacy_compliance.ai import adjudicate  # 延迟导入：没装/没配也能跑纯规则
                findings = adjudicate(
                    policy, rules, base_findings=findings, api_key=api_key,
                    base_url=req.get("baseUrl") or "https://api.deepseek.com",
                    model=req.get("model") or "deepseek-chat",
                    batch_size=int(req.get("batchSize") or 16),
                    max_workers=int(req.get("maxWorkers") or 8),
                    only_pending=bool(req.get("onlyPending")),
                    # 档位必须传下去：宽松档的提示词不同（只报完全没提/自相矛盾），
                    # 缓存键也带档位，否则切换档位会直接吃到另一档的旧结论。
                    standard=standard,
                    sdk_brief=sdk_brief,
                )
                # adjudicate() 内部对失败的批次是静默降级的，所以这里必须按 note 实际
                # 统计「有多少项真是模型给的」，否则 Key 无效时会谎报"AI 已生效"。
                # 不能用「note 里没有 ai-fallback」反推：21 个人工项的 note 是 manual，
                # 那样算出来永远 > 0，假 Key 也能通过。
                from privacy_compliance.ai import _is_ai_note, last_failed_batches
                n_ai = sum(1 for f in findings if _is_ai_note(f.note))
                n_fb = len(findings) - n_ai
                failed_batches = last_failed_batches()
                if n_ai == 0:
                    hint = (failed_batches[0] if failed_batches else
                            "模型未返回任何可用结论")
                    ai_meta = {"used": False, "reason":
                               "AI 研判全部失败，已降级为规则引擎结果。原因：" + hint +
                               "（请检查 baseUrl / API Key / 模型名，或稍后重试）",
                               "model": req.get("model") or "deepseek-chat",
                               "baseUrl": req.get("baseUrl") or "https://api.deepseek.com",
                               "aiCount": 0, "fallbackCount": n_fb,
                               "failedBatches": failed_batches[:3]}
                else:
                    ai_meta = {"used": True,
                               "reason": ("其中 %d 项 AI 未给出结论，已沿用规则引擎结果"
                                          % n_fb) if n_fb else "",
                               "model": req.get("model") or "deepseek-chat",
                               "aiCount": n_ai, "fallbackCount": n_fb}
            except Exception as exc:  # AI 挂了不能毁掉整次分析
                ai_meta = {"used": False,
                           "reason": "AI 研判失败，已降级为规则引擎结果：" + str(exc)[:300]}
                _log("[analyze] AI 失败：", exc)

    # 3) 用户手工覆盖（Web UI 里改过的结论要能带回来重算）
    overrides = req.get("overrides") or {}
    if overrides:
        for f in findings:
            ov = overrides.get(f.no)
            if not ov:
                continue
            if ov.get("conclusion"):
                f.conclusion = ov["conclusion"]
            if ov.get("process") is not None:
                f.process = ov["process"]
            if ov.get("advice") is not None:
                f.advice = ov["advice"]
            f.auto = False
            f.note = (f.note + "+manual").strip("+")

    sdk_cmp = sdk_mod.apply_sdk(findings, rules, policy, sdks) if sdks else None

    # 对立项最终收口：5.3.1.4 / 5.3.1.5 互斥。先按「检测对象的服务类型」定下适用哪一项
    # （操作者选定，或按「类型」栏文字推断），另一项不适用；类型未知时沿用
    # 「一项符合 → 另一项不适用」。
    findings = engine_mod.apply_pair_rules(
        findings, service_type=req.get("serviceType") or "auto",
        app_type=req.get("appType") or "", rules=rules)

    # 不符合项的整改建议不能是空的：规则库没配的按未命中的判据逐条生成。
    from privacy_compliance import enrich as enrich_mod
    n_advice = enrich_mod.ensure_advice(findings, rules)

    st = engine_mod.stats(findings, rules)
    f_by_no = {f.no: f for f in findings}

    # 4) 逐项装配成前端要的完整行
    # Beta evidence chains are opt-in and strictly additive: legacy output is
    # byte-for-byte unchanged unless the caller explicitly enables the field.
    import os
    beta_gate = os.getenv("BETA_PACKAGE_ANALYSIS_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}
    evidence_enabled = beta_gate and bool(req.get("evidenceChain") or req.get("evidence_chain"))
    evidence_builder = None
    if evidence_enabled:
        try:
            from beta_package_analysis.evidence import build_evidence_chain
            evidence_builder = build_evidence_chain
        except Exception:
            evidence_enabled = False
    rows = []
    for r in rules:
        f = f_by_no[r.no]
        rows.append({
            "no": r.no,
            "title": r.title,
            "section": r.section,
            "group": r.group,
            "category": r.category,
            "source": r.source,
            "priority": r.priority,
            "requirement": r.requirement,
            "classification": r.classification,
            "standard": r.standard,
            "mode": getattr(r, "mode", "policy"),
            "capture": bool(getattr(r, "capture", False)),
            "standardLevel": standard,
            "lenientDiffers": bool(getattr(r, "lenient", None) or getattr(r, "equivalents", None) or dates.is_date_rule(r)),
            "conclusion": f.conclusion,
            "process": f.process,
            "advice": f.advice,
            "evidence": policy.evidence(f.evidence, max_items=4),
            "auto": f.auto,
            "note": f.note,
            # 现场校验指引：去哪儿点 / 看什么 / 截什么图（脱敏的通用形态）
            "onsite": onsite.guide_for(r.no, r.source, getattr(r, "mode", "policy")),
            # 符合项：告诉操作者截隐私政策的哪一段原文
            "shotHint": enrich_mod.screenshot_hint(policy, f, r),
        })
        if evidence_enabled and evidence_builder is not None:
            try:
                rows[-1]["evidence_chain"] = [x.to_dict() for x in evidence_builder(policy, r, f, evidence=rows[-1]["evidence"])]
            except Exception as exc:
                _log("[analyze] evidence chain skipped:", exc)

    worklist = assist.build_worklist(rules, findings)
    return {
        "ok": True,
        "platform": platform,
        "standard": standard,
        "policy": _policy_summary(policy),
        "stats": st,
        "ai": ai_meta,
        "rows": rows,
        "worklist": worklist,
        "worklistStats": assist.worklist_stats(worklist),
        "serviceType": engine_mod.normalize_service_type(
            req.get("serviceType") or "auto", req.get("appType") or ""),
        "sdk": sdk_cmp,
        "adviceAuto": n_advice,
    }


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------

def _ensure_export_advice(req):
    """写报告前的最后一道闸：不符合项的整改建议不允许是「无」或空。"""
    rows = req.get("rows") or []
    rules_by_no = {r.no: r for r in engine_mod.load_rules(req.get("platform") or "weixin")}
    from privacy_compliance import enrich as enrich_mod
    findings = [Finding(no=r.get("no"), conclusion=r.get("conclusion") or PENDING,
                        process=r.get("process") or "", advice=r.get("advice") or "无",
                        evidence=r.get("evidence") or [], auto=bool(r.get("auto", True)),
                        note="") for r in rows if r.get("no")]
    enrich_mod.ensure_advice(findings, list(rules_by_no.values()))
    fixed = {f.no: f.advice for f in findings}
    req = dict(req)
    req["rows"] = [dict(r, advice=fixed.get(r.get("no"), r.get("advice"))) for r in rows]
    return req


def _findings_from_request(req, rules_by_no):
    """前端回传的是行数组；还原成 Finding，缺失项按待核实兜底。"""
    incoming = {r["no"]: r for r in (req.get("rows") or []) if r.get("no")}
    out = []
    for no in rules_by_no:
        row = incoming.get(no) or {}
        out.append(Finding(
            no=no,
            conclusion=row.get("conclusion") or PENDING,
            process=row.get("process") or "",
            advice=row.get("advice") or "无",
            evidence=row.get("evidence") or [],
            auto=bool(row.get("auto", True)),
            note=row.get("note") or "",
            processImages=row.get('processImages', []),
            adviceImages=row.get('adviceImages', []),
        ))
    return out


def cmd_export(req):
    from privacy_compliance.final_review import review
    from privacy_compliance.images import validate_images
    rows = req.get('rows') or []
    catalog = {r.no: r for r in engine_mod.load_rules(req.get('platform') or 'weixin')}
    generated, count = review(rows, catalog)
    if req.get('reviewOnly') is True:
        return {'ok': True, 'generatedAdvice': generated, 'nonconformCount': count}
    validate_images(rows)
    req = dict(req, rows=[dict(row, advice=generated[row['no']]) if row.get('no') in generated else row for row in rows])
    from privacy_compliance.docx_writer import ReportBuilder
    from privacy_compliance.xlsx_writer import XlsxBuilder

    platform = req.get("platform") or "weixin"
    rules = engine_mod.load_rules(platform)
    rules_by_no = {r.no: r for r in rules}

    findings = _findings_from_request(req, rules_by_no)

    out_dir = req.get("outDir") or os.path.join(ROOT, "out")
    os.makedirs(out_dir, exist_ok=True)
    product = (req.get("productName") or "").strip()
    if not product:
        raise ValueError("缺少检测对象名称（productName）")
    app_name = (req.get("appName") or "").strip() or product
    info = req.get("info") or {}
    stamp = req.get("stamp") or ""

    base = "%s_%s" % (_safe(product), stamp or "result")
    # 宽松档属于「先摸硬伤」的试算口径，不能和正式交付的严格档产物混名，
    # 否则同一目录下两份同名文件会互相覆盖，正式报告被悄悄顶掉。
    if engine_mod.normalize_standard(req.get("standard")) == "lenient":
        base += "_宽松口径"
    docx_path = os.path.join(out_dir, base + "_隐私合规检测报告.docx")
    xlsx_path = os.path.join(out_dir, base + "_检测结果汇总表.xlsx")

    ReportBuilder(platform).build(docx_path, findings, rules_by_no, info, product)
    XlsxBuilder(platform).build(xlsx_path, findings, rules_by_no, product, app_name)

    return {
        "ok": True,
        "docx": {"path": docx_path, "name": os.path.basename(docx_path),
                 "size": os.path.getsize(docx_path)},
        "xlsx": {"path": xlsx_path, "name": os.path.basename(xlsx_path),
                 "size": os.path.getsize(xlsx_path)},
        "stats": engine_mod.stats(findings, rules)
        if all(isinstance(f.conclusion, str) for f in findings) else {},
    }


def _safe(name):
    """文件名里不能出现路径分隔符与空白。"""
    bad = '/\\:*?"<>|\r\n\t '
    return "".join("_" if c in bad else c for c in name).strip("_") or "report"


# ---------------------------------------------------------------------------
# policy / probe
# ---------------------------------------------------------------------------

def cmd_policy(req):
    p = _policy_from_request(req)
    return {"ok": True, "policy": _policy_summary(p)}


def cmd_probe(_req):
    """插件启动时调一次，把环境问题暴露在 UI 上而不是让用户猜。"""
    from privacy_compliance.docx_writer import TEMPLATE_DOCX, TEMPLATE_XLSX
    checks = []
    for label, path in (("报告模板", TEMPLATE_DOCX), ("汇总表模板", TEMPLATE_XLSX)):
        checks.append({"name": label, "path": path, "ok": os.path.exists(path)})
    for mod in ("docx", "openpyxl", "lxml"):
        try:
            __import__(mod)
            checks.append({"name": "Python 库 " + mod, "ok": True, "path": ""})
        except Exception as exc:
            checks.append({"name": "Python 库 " + mod, "ok": False,
                           "path": str(exc)[:120]})
    overlays = {}
    # 已接好规则库 + items + 模板的平台；前端下拉应与这里一一对应。
    # 新增平台先在 docx_writer.PLATFORM_TEMPLATES / PLATFORM_PROFILES 注册，再写进这里，
    # 否则 /api/probe 不会报告它、也不能导出。
    for plat in ("weixin", "gzghao", "zhifubao", "miniapp", "harmony", "app"):
        rules = engine_mod.load_rules(plat)
        overlays[plat] = {
            "rules": len(rules),
            "with_checks": sum(1 for r in rules if r.checks),
        }
    return {
        "ok": True,
        "python": sys.executable,
        "root": ROOT,
        "checks": checks,
        "platforms": overlays,
        "aiAvailable": os.path.exists(os.path.join(ROOT, "privacy_compliance", "ai.py")),
    }


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

# 上传的临时目录：前后端共用一份，重复上传同名文件直接覆盖，不留垃圾。
UPLOAD_DIR = os.path.join(__import__("tempfile").gettempdir(), "privacy-compliance-upload")
ALLOWED_UPLOAD_EXT = (".docx", ".pdf", ".txt", ".md")


def cmd_upload(req):
    """前端上传的 base64 政策文件落盘，再交给 policy 解析。"""
    import base64
    name = os.path.basename(req.get("fileName") or "policy.docx")
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_UPLOAD_EXT:
        return _err("不支持的文件格式 %s，请上传 %s"
                     % (ext or "(无扩展名)", " / ".join(ALLOWED_UPLOAD_EXT)))
    blob = req.get("fileBase64") or ""
    if not blob:
        return _err("文件内容为空")
    try:
        data = base64.b64decode(blob.split(",")[-1])
    except Exception as exc:
        return _err("文件解码失败：" + str(exc))
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in name)
    path = os.path.join(UPLOAD_DIR, safe)
    with open(path, "wb") as f:
        f.write(data)
    summary = cmd_policy({"path": path})
    summary["path"] = path
    return summary


def cmd_test_model(req):
    """探一下 baseUrl + apiKey + model 能不能通，返回一条真实回复。"""
    base_url = (req.get("baseUrl") or "").strip().rstrip("/")
    api_key = (req.get("apiKey") or "").strip()
    model = (req.get("model") or "").strip()
    if not base_url:
        return _err("请先填 baseUrl（例如 https://api.deepseek.com）")
    if not model:
        return _err("请先填模型名")
    from privacy_compliance.ai import DeepSeekClient, AiError
    client = DeepSeekClient(base_url=base_url, api_key=api_key, model=model, timeout=40)
    try:
        reply = client.chat([{"role": "user", "content": "只回四个字：连接正常"}],
                            max_tokens=32, json_mode=False)
    except AiError as exc:
        return _err(str(exc))
    except Exception as exc:
        return _err(str(exc)[:400])
    return {"ok": True, "model": model, "baseUrl": base_url,
            "reply": (reply or "").strip()[:120]}


def cmd_health(req):
    """界面启动时读一次：版本、解释器、导出目录、可选服务商。

    两个宿主（本地 Web 服务 / DSH 插件）都调这一个，避免「面板显示 undefined」。
    """
    from privacy_compliance.providers import PROVIDERS
    out = (req.get("outDir") or "").strip() or os.path.join(
        os.path.expanduser("~"), ".privacy-compliance", "out")
    version = "0.0.0"
    try:
        with open(os.path.join(ROOT, "package.json"), encoding="utf-8") as f:
            version = json.load(f).get("version") or version
    except Exception:
        pass
    return {
        "ok": True,
        "version": version,
        "python": sys.version.split()[0],
        "root": ROOT,
        "outDir": out,
        "providers": PROVIDERS,
    }


def cmd_projects(_req):
    from privacy_compliance import projects as store
    return {"ok": True, "dir": store.DIR, "projects": store.list_projects()}


def cmd_project_get(req):
    from privacy_compliance import projects as store
    pid = (req.get("id") or req.get("pid") or "").strip()
    rec = store.load(pid) if pid else None
    if rec is None:
        return _err("项目不存在", code="not-found")
    return {"ok": True, "project": rec}


def cmd_project_save(req):
    from privacy_compliance import projects as store
    pid = (req.get("id") or "").strip()
    rec = store.patch(pid, req) if pid else store.save(req)
    return {"ok": True, "id": rec["id"], "updatedAt": rec["updatedAt"]}


def cmd_project_delete(req):
    from privacy_compliance import projects as store
    pid = (req.get("id") or req.get("pid") or "").strip()
    return {"ok": True, "deleted": store.delete(pid) if pid else False}


def cmd_fetch_url(req):
    """把一个公网网页抓成纯文本（用于第三方 SDK 清单网址）。"""
    from privacy_compliance.fetch import fetch_text
    try:
        return fetch_text(req.get("url") or "")
    except ValueError as exc:
        return _err(str(exc))


COMMANDS = {
    "analyze": cmd_analyze,
    "fetch_url": cmd_fetch_url,
    "upload": cmd_upload,
    "test_model": cmd_test_model,
    "health": cmd_health,
    "projects": cmd_projects,
    "project_get": cmd_project_get,
    "project_save": cmd_project_save,
    "project_delete": cmd_project_delete,
    "export": cmd_export,
    "policy": cmd_policy,
    "probe": cmd_probe,
}


def main(argv=None):
    ap = argparse.ArgumentParser(description="privacy-compliance 命令行后端")
    ap.add_argument("command", choices=sorted(COMMANDS))
    args = ap.parse_args(argv)
    try:
        req = _read_stdin_json()
    except Exception as exc:
        return _fail("请求 JSON 解析失败：" + str(exc), code="bad-request")
    try:
        result = COMMANDS[args.command](req)
        _emit(result)
        return 0
    except FileNotFoundError as exc:
        return _fail(str(exc), code="not-found")
    except ValueError as exc:
        return _fail(str(exc), code="bad-request")
    except Exception as exc:
        _log(traceback.format_exc())
        return _fail(str(exc), code="internal",
                     detail=traceback.format_exc()[-1500:])


if __name__ == "__main__":
    sys.exit(main())
