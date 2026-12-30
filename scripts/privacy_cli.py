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
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("stdin JSON 必须是对象")
    return parsed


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

def _sanitize_hyperlinks(raw_hl):
    if not isinstance(raw_hl, list):
        return []
    cleaned = []
    for it in raw_hl[:200]:
        if not isinstance(it, dict):
            continue
        u = str(it.get("url") or "").strip()
        if u.startswith(("http://", "https://")):
            cleaned.append({
                "url": u,
                "text": str(it.get("text") or "")[:120],
                "context": str(it.get("context") or "")[:360],
                "heading": str(it.get("heading") or "")[:100],
                "source": str(it.get("source") or "upload-hyperlink")[:40],
            })
    return cleaned


def _opt_str(req, key, default=""):
    raw = req.get(key)
    if raw is None:
        return default
    if isinstance(raw, str):
        return raw
    raise ValueError("参数 %s 必须是字符串" % key)


def _as_dict(val, key="对象"):
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError("参数 %s 必须是对象" % key)
    return val


def _sanitize_links_report(lr):
    if not isinstance(lr, dict):
        return None
    out = dict(lr)
    items = out.get("items")
    if items is not None:
        if not isinstance(items, list):
            raise ValueError("linksReport.items 必须是数组")
        out["items"] = [it for it in items if isinstance(it, dict)]
    return out


def _int_param(req, key, default, lo=1, hi=None):
    raw = req.get(key)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        val = default
    elif isinstance(raw, bool):
        raise ValueError("参数 %s 必须为整数" % key)
    else:
        try:
            val = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("参数 %s 必须为整数" % key) from exc
    if lo is not None and val < lo:
        raise ValueError("参数 %s 不能小于 %d" % (key, lo))
    if hi is not None and val > hi:
        val = hi
    return val


def _safe_tmp_name(raw_name, prefix="req"):
    import uuid
    base = os.path.basename(raw_name or "policy.docx")
    stem, ext = os.path.splitext(base)
    safe_stem = "".join(c if (c.isalnum() or c in "._-") else "_" for c in stem)[:40] or "policy"
    return "%s-%s-%s%s" % (prefix, uuid.uuid4().hex[:10], safe_stem, ext.lower())


def _policy_from_request(req):
    """请求可以给 text（裸文本）、path（本地文件）或 fileBase64（上传文件）。"""
    text = _opt_str(req, "text").strip()
    path = _opt_str(req, "path").strip()
    b64 = _opt_str(req, "fileBase64")
    if path:
        if not os.path.exists(path):
            raise FileNotFoundError("政策文件不存在：" + path)
        return load_policy(path)
    if b64:
        import base64
        raw_name = os.path.basename(_opt_str(req, "fileName") or _opt_str(req, "name") or "policy.docx")
        ext = os.path.splitext(raw_name)[1].lower()
        if ext not in ALLOWED_UPLOAD_EXT:
            raise ValueError("不支持的文件格式 %s，请上传 %s"
                             % (ext or "(无扩展名)", " / ".join(ALLOWED_UPLOAD_EXT)))
        data = base64.b64decode(b64.split(",", 1)[-1])
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        tmp_path = os.path.join(UPLOAD_DIR, _safe_tmp_name(raw_name, "req"))
        with open(tmp_path, "wb") as f:
            f.write(data)
        try:
            p = load_policy(tmp_path)
            p.path = ""
            p.name = (_opt_str(req, "name") or os.path.splitext(raw_name)[0] or "隐私政策")
            return p
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    if not text:
        raise ValueError("缺少政策内容：请提供 text、path 或 fileBase64")
    p = _policy_from_text(text, _opt_str(req, "name"))
    raw_hl = req.get("hyperlinks") or req.get("policyHyperlinks")
    if isinstance(raw_hl, list):
        p.hyperlinks = _sanitize_hyperlinks(raw_hl)
    return p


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
    d["fullText"] = p.full_text
    d["hyperlinks"] = list(getattr(p, "hyperlinks", []) or [])[:200]
    return d


def _policy_sig(text):
    import hashlib
    s = (text or "").strip()
    return hashlib.sha1(s.encode("utf-8")).hexdigest()[:16] if s else ""


def _artifact_has_raw_facts(art):
    return isinstance(art, dict) and any(
        bool(art.get(k))
        for k in ("manifest", "permissions", "packages", "usage",
                  "capabilities", "thirdPartyFrameworks", "assets", "nativeLibs",
                  "apiRefs", "policyPages", "appConfig", "privacyCollected",
                  "requiredReasonAPIs", "trackingDomains",
                  "harmonyPermissions", "ohpmPackages", "dexGraph", "macho",
                  "pierce", "endpoints", "features", "packer")
    )


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------

def _emit_stderr_progress(evt):
    """通过 stderr 输出结构化进度行，不污染 stdout 的 JSON 结果。"""
    try:
        sys.stderr.write("@@PROGRESS@@" + json.dumps(evt, ensure_ascii=False) + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def cmd_analyze(req, progress_cb=None, cancel_event=None):
    from privacy_compliance.ai import AiCancelledError

    def _prog(phase, done, total, pct, text):
        if cancel_event is not None and cancel_event.is_set():
            raise AiCancelledError("已取消检测")
        if progress_cb is not None:
            try:
                progress_cb({
                    "phase": phase,
                    "done": int(done),
                    "total": int(total),
                    "percent": int(max(0, min(99, pct))),
                    "text": str(text or ""),
                })
            except Exception:
                pass

    platform = _opt_str(req, "platform") or "weixin"
    template_id = _opt_str(req, "templateId").strip()
    template_name = ""
    try:
        _prog("policy", 0, 1, 2, "正在读取隐私政策与规则库…")
        policy = _policy_from_request(req)
        rules = engine_mod.load_rules(platform, template_id=template_id or None)
        if template_id:
            from privacy_compliance import custom_templates as _ct_mod
            _tpl_obj = _ct_mod.get_template(template_id)
            if _tpl_obj:
                template_name = str(_tpl_obj.get("name") or "")
        rules_by_no = {r.no: r for r in rules}
        _prog("policy", 1, 1, 6, "已读取政策原文（%d 字），正在执行规则初判…" % policy.n_chars)
    except AiCancelledError:
        return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消检测"}

    # 第三方 SDK 清单：操作者贴进来（或由 fetch_url 抓回来）的清单，作为 AI 研判的上下文，
    # 并在规则层逐个核对隐私政策有没有提到。
    sdk_text = _opt_str(req, "sdkText")
    sdk_brief = ""
    sdks = []
    try:
        from privacy_compliance import sdk as sdk_mod
        sdks = sdk_mod.parse(sdk_text)
        sdk_brief = sdk_mod.brief(sdks)
    except Exception as exc:
        _log("[analyze] SDK 清单解析失败：", exc)

    # 判定口径：strict（默认，正式报告口径）/ lenient（只报"完全没提"与"自相矛盾"）
    standard = engine_mod.normalize_standard(_opt_str(req, "standard") or None)

    # 安装包静态事实（Beta 包解析的产出）：作为政策侧 AI 研判的交叉核对线索，
    # 并逐项附到结果行上。静态事实只能证明「包里具备该能力」，证明不了
    # 「运行时真这么干」，所以这里只当证据用，绝不据此改结论。
    artifact = req.get("artifact") if isinstance(req.get("artifact"), dict) else None
    package_brief = ""
    pkg_by_no = {}
    package_meta = None
    if artifact:
        try:
            from beta_package_analysis import ai_judge as _aj
            from beta_package_analysis import judge as _judge_mod
            pkg_platform = artifact.get("platform") or _guess_platform(artifact)
            # 包是旧口径解析的、而现在政策按另一套规则库在跑时，不能直接把
            # 旧 findings 的编号当成本次编号：97 项与 184 项里同一个 5.2.7.1
            # 指向的是不同检测项。包格式与当前口径相容就按当前口径重算一次
            # 静态判定（纯本地、毫秒级），这样行关联和政策交叉核对都是对的。
            policy_text = getattr(policy, "full_text", "") or ""
            cur_sig = _policy_sig(policy_text)
            need_reeval = False
            if not _judge_mod.platform_mismatch(artifact, platform):
                if str(pkg_platform) != str(platform):
                    need_reeval = True
                elif policy_text and _artifact_has_raw_facts(artifact) and (
                    not artifact.get("crossChecked")
                    or (artifact.get("crossPolicySig") or "") != cur_sig
                ):
                    need_reeval = True
            if need_reeval:
                # judge.evaluate 的 policy 是**纯文本**（内部直接 .lower()），
                # 而这里的 policy 是 Policy 对象——传对象进去会整段装配失败。
                artifact = dict(artifact)
                artifact["findings"] = _judge_mod.evaluate(
                    artifact, platform, policy=policy_text or None)
                artifact["judgeStats"] = _judge_mod.summarize(artifact["findings"])
                artifact["crossChecked"] = bool(policy_text)
                artifact["crossPolicySig"] = cur_sig
                pkg_platform = platform
            facts = _aj._facts_block(artifact, pkg_platform)
            lines = []
            for pf in (artifact.get("findings") or [])[:60]:
                ev = "；".join(str(e) for e in (pf.get("evidence") or [])[:2])
                lines.append("- %s %s｜%s｜%s" % (pf.get("no") or "", pf.get("title") or "",
                                                pf.get("suggested") or "", ev[:120]))
            package_brief = (facts + "\n\n【包侧规则初判（待核实，非结论）】\n"
                             + "\n".join(lines))[:6000]
            if str(pkg_platform) == str(platform):
                pkg_by_no = {str(pf.get("no")): pf for pf in (artifact.get("findings") or [])
                             if pf.get("no")}
            package_meta = {
                "name": artifact.get("name") or "",
                "format": artifact.get("format") or "",
                "platform": pkg_platform,
                "bundleId": artifact.get("bundleId") or "",
                "versionName": artifact.get("versionName") or "",
                "nFindings": len(artifact.get("findings") or []),
                "rowLinked": len(pkg_by_no),
                "platformMismatch": bool(pkg_by_no == {} and artifact.get("findings")),
            }
        except Exception as exc:
            _log("[analyze] 安装包事实装配失败：", exc)
            package_brief = ""
            package_meta = {"error": str(exc)[:200]}

    # 1) 规则引擎初判（纯本地，瞬时）
    findings = engine_mod.analyze(policy, platform, standard, template_id=template_id or None)
    ai_meta = {"used": False, "reason": ""}
    try:
        _prog("rule", 1, 1, 12, "本机规则初判完成（%d 项）" % len(rules))
    except AiCancelledError:
        return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消检测"}

    # 1.5) 可选主动联网探测政策内含 SDK / 应用链接（后端默认关闭，保证离线单测零联网）
    links_report = None
    links_brief = ""
    from privacy_compliance import links as links_mod
    if req.get("linksReport") is not None:
        links_report = _sanitize_links_report(req.get("linksReport"))
    elif req.get("probeLinks"):
        try:
            _prog("links", 0, 1, 14, "正在提取并联网核验政策内 SDK/应用链接…")
            links_report = links_mod.probe_policy_links(
                policy,
                sdk_text=sdk_text,
                artifact=artifact,
                max_links=_int_param(req, "maxLinks", 20, lo=0, hi=100),
                timeout=_int_param(req, "linkTimeout", 8, lo=1, hi=60),
                progress=(lambda d, t, m: _prog(
                    "links", d, t, 14 + (18 * d / max(1, t)), m
                )) if progress_cb else None,
                cancel_event=cancel_event,
            )
        except AiCancelledError:
            return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消检测"}
        except Exception as exc:
            _log("[analyze] 链接核验失败：", exc)
            links_report = None
    if links_report:
        links_brief = links_mod.format_links_brief(links_report)

    # 2) 可选 AI 语义研判
    if req.get("useAi"):
        from privacy_compliance.providers import is_keyless_base_url
        provider_name = _opt_str(req, "provider").strip().lower()
        api_key = _opt_str(req, "apiKey").strip()
        raw_base = _opt_str(req, "baseUrl").strip()
        if provider_name == "custom" and not raw_base:
            ai_meta = {"used": False, "reason": "自定义服务商必须填写接口地址（baseUrl），已仅使用规则引擎"}
        else:
            used_base = raw_base or "https://api.deepseek.com"
            if not api_key and not is_keyless_base_url(used_base):
                ai_meta = {"used": False, "reason": "未提供 API Key，已仅使用规则引擎"}
            else:
                try:
                    from privacy_compliance.ai import (
                        adjudicate,
                        last_usage_summary,
                        resolve_model,
                    )
                    used_model = resolve_model(used_base, _opt_str(req, "model"))
                    _prog("ai", 0, 1, 34, "正在调用 AI 语义研判（%s）…" % (used_model or used_base))
                    findings = adjudicate(
                        policy, rules, base_findings=findings, api_key=api_key,
                        base_url=used_base,
                        model=used_model,
                        batch_size=_int_param(req, "batchSize", 16, lo=1, hi=64),
                        max_workers=_int_param(req, "maxWorkers", 8, lo=1, hi=16),
                        only_pending=bool(req.get("onlyPending")),
                        standard=standard,
                        sdk_brief=sdk_brief,
                        package_brief=package_brief,
                        links_brief=links_brief,
                        progress=(lambda d, t, m: _prog(
                            "ai", d, t, 34 + (59 * d / max(1, t)), "AI 语义研判：" + m
                        )) if progress_cb else None,
                        cancel_event=cancel_event,
                    )
                    from privacy_compliance.ai import _is_ai_note, last_failed_batches
                    n_ai = sum(1 for f in findings if _is_ai_note(f.note))
                    n_fb = sum(1 for f in findings if "ai-fallback" in (f.note or "").split("+"))
                    failed_batches = last_failed_batches()
                    usage = last_usage_summary()
                    if n_ai == 0 and n_fb == 0 and not failed_batches:
                        ai_meta = {"used": False,
                                   "reason": "当前无待 AI 研判的条目",
                                   "model": used_model,
                                   "baseUrl": used_base,
                                   "aiCount": 0, "fallbackCount": 0}
                    elif n_ai == 0:
                        hint = (failed_batches[0] if failed_batches else
                                "模型未返回任何可用结论")
                        ai_meta = {"used": False, "reason":
                                   "AI 研判全部失败，已降级为规则引擎结果。原因：" + hint +
                                   "（请检查 baseUrl / API Key / 模型名，或稍后重试）",
                                   "model": used_model,
                                   "baseUrl": used_base,
                                   "aiCount": 0, "fallbackCount": n_fb,
                                   "failedBatches": failed_batches[:3]}
                    else:
                        ai_meta = {"used": True,
                                   "reason": ("其中 %d 项 AI 未给出结论，已沿用规则引擎结果"
                                              % n_fb) if n_fb else "",
                                   "model": used_model,
                                   "aiCount": n_ai, "fallbackCount": n_fb}
                    if usage and usage.get("requests"):
                        ai_meta["usage"] = usage
                        if "elapsedMs" in usage:
                            ai_meta["elapsedMs"] = usage["elapsedMs"]
                except AiCancelledError:
                    return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消检测"}
                except Exception as exc:  # AI 挂了不能毁掉整次分析
                    ai_meta = {"used": False,
                               "reason": "AI 研判失败，已降级为规则引擎结果：" + str(exc)[:300]}
                    _log("[analyze] AI 失败：", exc)

    sdk_cmp = sdk_mod.apply_sdk(findings, rules, policy, sdks) if sdks else None
    if links_report:
        links_mod.apply_link_notes(findings, rules, links_report, ai_used=bool(ai_meta.get("used")))
    link_map = links_mod.match_links_to_rules(rules, links_report) if links_report else {}

    # 3) 用户手工覆盖（Web UI 里改过的结论始终优先，不得被规则或链接核验改写）
    overrides = req.get("overrides")
    if overrides is not None and not isinstance(overrides, dict):
        raise ValueError("overrides 必须是对象")
    if overrides:
        for f in findings:
            ov = overrides.get(f.no)
            if ov is None:
                continue
            if not isinstance(ov, dict):
                raise ValueError("overrides[%s] 必须是对象" % f.no)
            if not ov:
                continue
            if ov.get("conclusion") is not None:
                if not isinstance(ov.get("conclusion"), str):
                    raise ValueError("overrides[%s].conclusion 必须是字符串" % f.no)
                if ov["conclusion"]:
                    f.conclusion = ov["conclusion"]
                    if f.conclusion in (CONFORM, engine_mod.NA) and ov.get("advice") is None:
                        f.advice = "无"
            if ov.get("process") is not None:
                if not isinstance(ov.get("process"), str):
                    raise ValueError("overrides[%s].process 必须是字符串" % f.no)
                f.process = ov["process"]
            if ov.get("advice") is not None:
                if not isinstance(ov.get("advice"), str):
                    raise ValueError("overrides[%s].advice 必须是字符串" % f.no)
                f.advice = ov["advice"]
            if ov.get("processImages") is not None:
                if not isinstance(ov.get("processImages"), list):
                    raise ValueError("overrides[%s].processImages 必须是数组" % f.no)
                f.processImages = list(ov["processImages"])
            if ov.get("adviceImages") is not None:
                if not isinstance(ov.get("adviceImages"), list):
                    raise ValueError("overrides[%s].adviceImages 必须是数组" % f.no)
                f.adviceImages = list(ov["adviceImages"])
            f.auto = False
            f.note = (f.note + "+manual").strip("+")

    # 对立项最终收口：5.3.1.4 / 5.3.1.5 互斥。先按「检测对象的服务类型」定下适用哪一项
    # （操作者选定，或按「类型」栏文字推断），另一项不适用；类型未知时沿用
    # 「一项符合 → 另一项不适用」。
    findings = engine_mod.apply_pair_rules(
        findings, service_type=_opt_str(req, "serviceType") or "auto",
        app_type=_opt_str(req, "appType"), rules=rules)

    # 不符合项的整改建议不能是空的：规则库没配的按未命中的判据逐条生成。
    from privacy_compliance import enrich as enrich_mod
    n_advice = enrich_mod.ensure_advice(findings, rules)

    st = engine_mod.stats(findings, rules)
    f_by_no = {f.no: f for f in findings}

    # 4) 逐项装配成前端要的完整行
    # Beta evidence chains are opt-in and strictly additive: legacy output is
    # byte-for-byte unchanged unless the caller explicitly enables the field.
    from privacy_compliance import flag as flag_mod
    beta_gate = (
        os.getenv("BETA_PACKAGE_ANALYSIS_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
        or bool(flag_mod.is_enabled().get("enabled"))
    )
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
            "onsite": onsite.guide_for(r.no, r.source, getattr(r, "mode", "policy"), title=r.title, platform=platform),
            # 符合项：告诉操作者截隐私政策的哪一段原文
            "shotHint": enrich_mod.screenshot_hint(policy, f, r),
        })
        if evidence_enabled and evidence_builder is not None:
            try:
                rows[-1]["evidence_chain"] = [x.to_dict() for x in evidence_builder(policy, r, f, evidence=rows[-1]["evidence"])]
            except Exception as exc:
                _log("[analyze] evidence chain skipped:", exc)
        # 安装包侧证据（Beta 包解析）：只作证据展示，不参与结论计算。
        pf = pkg_by_no.get(r.no)
        if pf:
            rows[-1]["pkg"] = {
                "suggested": pf.get("suggested") or "",
                "confidence": pf.get("confidence") or "",
                "evidence": [str(e) for e in (pf.get("evidence") or [])[:4]],
                "ai": pf.get("aiConclusion") or "",
                "aiReason": pf.get("aiReason") or "",
                "aiNote": pf.get("aiNote") or "",
            }
        lk = link_map.get(r.no)
        if lk:
            rows[-1]["linkChecks"] = lk

    try:
        _prog("assemble", 1, 1, 97, "正在汇总证据与待办清单…")
    except AiCancelledError:
        return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消检测"}
    worklist = assist.build_worklist(rules, findings, platform=platform)
    return {
        "ok": True,
        "platform": platform,
        "templateId": template_id,
        "templateName": template_name,
        "standard": standard,
        "policy": _policy_summary(policy),
        "stats": st,
        "ai": ai_meta,
        "rows": rows,
        "worklist": worklist,
        "worklistStats": assist.worklist_stats(worklist),
        "serviceType": engine_mod.normalize_service_type(
            _opt_str(req, "serviceType") or "auto", _opt_str(req, "appType")),
        "sdk": sdk_cmp,
        "links": links_mod.public_report(links_report) if links_report else None,
        "package": package_meta,
        "adviceAuto": n_advice,
    }


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------

def _findings_from_request(req, rules_by_no):
    """前端回传的是行数组；还原成 Finding，缺失项按待核实兜底。"""
    incoming = {}
    for r in (req.get("rows") or []):
        if not isinstance(r, dict):
            continue
        rno = r.get("no")
        if rno is None:
            continue
        if not isinstance(rno, str):
            raise ValueError("rows[].no 必须是字符串")
        if rno:
            incoming[rno] = r
    out = []
    for no in rules_by_no:
        row = incoming.get(no) or {}
        concl = _opt_str(row, "conclusion") or PENDING
        proc = _opt_str(row, "process")
        adv = _opt_str(row, "advice") or "无"
        note = _opt_str(row, "note")
        ev = row.get("evidence")
        if ev is not None and not isinstance(ev, list):
            raise ValueError("rows[%s].evidence 必须是数组" % no)
        p_imgs = row.get("processImages")
        a_imgs = row.get("adviceImages")
        out.append(Finding(
            no=no,
            conclusion=concl,
            process=proc,
            advice=adv,
            evidence=[] if ev is None else [str(x) for x in ev],
            auto=bool(row.get("auto", True)),
            note=note,
            processImages=[] if p_imgs is None else p_imgs,
            adviceImages=[] if a_imgs is None else a_imgs,
        ))
    return out


def cmd_export(req):
    from privacy_compliance.final_review import review
    from privacy_compliance.images import validate_images
    rows = req.get("rows")
    if rows is None:
        rows = []
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise ValueError("rows 必须是对象数组")
    for r in rows:
        _opt_str(r, "no")
        _opt_str(r, "conclusion")
        _opt_str(r, "process")
        _opt_str(r, "advice")
    info = req.get("info")
    if info is None:
        info = {}
    if not isinstance(info, dict):
        raise ValueError("info 必须是对象")
    platform = _opt_str(req, "platform") or "weixin"
    template_id = _opt_str(req, "templateId").strip()
    catalog = {r.no: r for r in engine_mod.load_rules(platform, template_id=template_id or None)}
    generated, count = review(rows, catalog)
    if req.get('reviewOnly') is True:
        return {'ok': True, 'generatedAdvice': generated, 'nonconformCount': count}
    validate_images(rows)
    req = dict(req, rows=[dict(row, advice=generated[row['no']]) if row.get('no') in generated else row for row in rows])
    from privacy_compliance import custom_templates as _ct_mod
    from privacy_compliance.docx_writer import ReportBuilder
    from privacy_compliance.xlsx_writer import XlsxBuilder

    rules = engine_mod.load_rules(platform, template_id=template_id or None)
    rules_by_no = {r.no: r for r in rules}
    tpl_info = _ct_mod.resolve_export_templates(platform, template_id=template_id)

    findings = _findings_from_request(req, rules_by_no)

    out_dir = _opt_str(req, "outDir") or os.path.join(ROOT, "out")
    os.makedirs(out_dir, exist_ok=True)
    product = _opt_str(req, "productName").strip()
    if not product:
        raise ValueError("缺少检测对象名称（productName）")
    app_name = _opt_str(req, "appName").strip() or product
    stamp_raw = _opt_str(req, "stamp").strip()
    stamp_safe = _safe(stamp_raw) if stamp_raw else "result"

    base = "%s_%s" % (_safe(product), stamp_safe)
    # 宽松档属于「先摸硬伤」的试算口径，不能和正式交付的严格档产物混名，
    # 否则同一目录下两份同名文件会互相覆盖，正式报告被悄悄顶掉。
    if engine_mod.normalize_standard(_opt_str(req, "standard") or None) == "lenient":
        base += "_宽松口径"
    # Android 与 iOS 共用同一套 184 项规则、同一个检测对象名，只靠 product 区分
    # 会让「同一款 App 的安卓包和 iOS 包」两份报告撞名 —— 后导出的那份直接覆盖前一份。
    # 只有这两个平台需要后缀，公众号/小程序口径本身互斥，不必也不该改动它们的文件名。
    if platform in ("android", "ios"):
        base += "_" + ("Android" if platform == "android" else "iOS")
    docx_path = os.path.join(out_dir, base + "_隐私合规检测报告.docx")
    xlsx_path = os.path.join(out_dir, base + "_检测结果汇总表.xlsx")
    out_real = os.path.realpath(out_dir)
    if (not os.path.realpath(docx_path).startswith(out_real + os.sep)
            or not os.path.realpath(xlsx_path).startswith(out_real + os.sep)):
        raise ValueError("非法的导出文件名")

    pkg_appendix = req.get("artifact") if (bool(req.get("includePkgAppendix")) and isinstance(req.get("artifact"), dict)) else None
    ReportBuilder(
        platform,
        template=tpl_info["docxPath"],
        profile_overrides=tpl_info["profileOverrides"],
        is_custom_template=tpl_info["isCustomTemplate"],
        is_custom_docx=tpl_info["isCustomDocx"],
    ).build(docx_path, findings, rules_by_no, info, product, artifact=pkg_appendix)
    XlsxBuilder(
        platform,
        template=tpl_info["xlsxPath"],
        profile_overrides=tpl_info["profileOverrides"],
    ).build(xlsx_path, findings, rules_by_no, product, app_name, info, artifact=pkg_appendix)

    return {
        "ok": True,
        "docx": {"path": docx_path, "name": os.path.basename(docx_path),
                 "size": os.path.getsize(docx_path)},
        "xlsx": {"path": xlsx_path, "name": os.path.basename(xlsx_path),
                 "size": os.path.getsize(xlsx_path)},
        "stats": engine_mod.stats(findings, rules)
        if all(isinstance(f.conclusion, str) for f in findings) else {},
    }


def _safe(name, max_chars=60):
    """文件名里不能出现路径分隔符与空白，也不允许纯点号穿越段或超长导致 Errno 63。"""
    bad = '/\\:*?"<>|\r\n\t '
    res = "".join("_" if c in bad else c for c in str(name or "")).strip("_")
    if len(res) > max_chars:
        res = res[:max_chars].rstrip("._-")
    if not res or set(res) <= {"."}:
        return "report"
    return res


# ---------------------------------------------------------------------------
# beta 包解析
# ---------------------------------------------------------------------------

def cmd_artifact_parse(req, raw=None, progress_cb=None, cancel_event=None, release_raw=False):
    """解析安装包，返回事实 + 规则映射（Beta）。"""
    from privacy_compliance.ai import AiCancelledError

    def _prog(phase, done, total, pct, text):
        if cancel_event is not None and cancel_event.is_set():
            raise AiCancelledError("已取消解析")
        if progress_cb is not None:
            try:
                progress_cb({
                    "phase": phase,
                    "done": int(done),
                    "total": int(total),
                    "percent": int(max(0, min(99, pct))),
                    "text": str(text or ""),
                })
            except Exception:
                pass

    import base64
    from beta_package_analysis.api import parse_bytes, parse_file
    from beta_package_analysis import judge

    try:
        _prog("unpack", 0, 1, 15, "正在解析安装包结构与静态事实…")
    except AiCancelledError:
        return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消解析"}

    name = _opt_str(req, "name").strip()
    wxid = _opt_str(req, "wxid").strip()
    parts = req.get("parts") if isinstance(req.get("parts"), list) else None
    if raw is not None:
        # 流式通路：字节已经是 bytes/bytearray/memoryview，不经过 base64，省掉 1/3 体积与双倍拷贝。
        try:
            result = parse_bytes(raw, name or "artifact", wxid=wxid, parts=parts)
        finally:
            if release_raw and isinstance(raw, bytearray):
                raw.clear()
    elif _opt_str(req, "path"):
        result = parse_file(_opt_str(req, "path"), {"wxid": wxid} if wxid else None)
    elif _opt_str(req, "dataBase64"):
        blob = _opt_str(req, "dataBase64")
        if blob.startswith("data:"):
            blob = blob.split(",", 1)[-1]
        try:
            raw = base64.b64decode(blob, validate=False)
        except Exception as exc:
            raise ValueError("dataBase64 解码失败：%s" % exc)
        result = parse_bytes(raw, name or "artifact", wxid=wxid, parts=parts)
    else:
        raise ValueError("path 或 dataBase64 至少要给一个")

    if name:
        result["name"] = name

    wanted = _opt_str(req, "platform").strip()
    detected = _guess_platform(result)
    platform = wanted or detected
    mismatch = judge.platform_mismatch(result, platform) if wanted else ""
    if wanted and mismatch and detected:
        result["platformAutoSwitched"] = {"from": wanted, "to": detected}
        result["platformWarning"] = ("%s 本次已按安装包格式自动改用「%s」口径判定。"
                                     % (mismatch, detected))
        platform = detected
    elif mismatch:
        result["platformWarning"] = mismatch
    result["platform"] = platform
    result["detectedPlatform"] = detected

    policy = _opt_str(req, "policy")
    policy_obj = None
    if not policy and _opt_str(req, "policyBase64"):
        try:
            policy_obj = _policy_obj_from_upload(_opt_str(req, "policyBase64"),
                                                 _opt_str(req, "policyName") or "policy.docx")
            policy = policy_obj.full_text or ""
        except Exception as exc:
            _log("[artifact] 政策文件解析失败：", exc)
            result["policyError"] = str(exc)[:200]
    try:
        result["findings"] = judge.evaluate(result, platform, policy=policy or None)
        result["judgeStats"] = judge.summarize(result["findings"])
        result["crossChecked"] = bool(policy)
        result["crossPolicySig"] = _policy_sig(policy)
    except Exception as exc:
        _log("[artifact] judge failed:", exc)
        result["findings"] = []
        result["judgeStats"] = {"total": 0, "hit": 0, "error": str(exc)[:200]}
        result["judgeError"] = str(exc)[:300]

    try:
        _prog("judge", 1, 1, 28, "静态规则映射完成（命中 %d 项线索）" % len(result.get("findings") or []))
    except AiCancelledError:
        return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消解析"}

    # 可选：让模型基于包内事实逐条研判。
    # 静态证据只能证明「有这个能力」，判不了「实际这么干」；但报告里要写的是
    # 符合/不符合。这一层的价值是把多条事实合成一个可签字的判断，
    # 代价是可能编造 —— 所以它输出的只是「建议」，且必须引用具体事实。
    if req.get("useAi"):
        try:
            result["ai"] = _artifact_ai(
                result, platform, req, policy_text=policy, policy_obj=policy_obj,
                progress_cb=progress_cb, cancel_event=cancel_event,
            )
        except AiCancelledError:
            return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消解析"}
    elif req.get("policy") or req.get("policyBase64"):
        # 没开 AI 但给了政策：登记一下，后面「分析」那一步补跑 AI 时要用它
        result["policyForAi"] = policy
        if policy_obj is not None and getattr(policy_obj, "hyperlinks", None):
            result["policyHyperlinks"] = list(policy_obj.hyperlinks)[:200]

    result["aiCrossChecked"] = bool(policy and (result.get("ai") or {}).get("used"))
    return {"ok": True, **result}


def _artifact_ai(result, platform, req, policy_text="", policy_obj=None,
                 progress_cb=None, cancel_event=None):
    """跑 AI 研判并把结果合并进 findings。任何失败都如实返回，不假装成功。

    `policy_text` 由调用方传**已解出的政策正文**：政策在前端可能以 docx 的
    base64 形式上传，只从 req["policy"] 取会拿到空串，于是界面显示
    「已交叉核对」而模型其实一个字都没读到 —— 这正是「给了政策又给了包，
    AI 却像没看见政策」的根因。
    """
    from beta_package_analysis import ai_judge
    from privacy_compliance import engine as engine_mod
    from privacy_compliance.ai import AiCancelledError, resolve_model
    from privacy_compliance.providers import is_keyless_base_url

    def _prog(phase, done, total, pct, text):
        if cancel_event is not None and cancel_event.is_set():
            raise AiCancelledError("已取消解析")
        if progress_cb is not None:
            try:
                progress_cb({
                    "phase": phase,
                    "done": int(done),
                    "total": int(total),
                    "percent": int(max(0, min(99, pct))),
                    "text": str(text or ""),
                })
            except Exception:
                pass

    provider_name = _opt_str(req, "provider").strip().lower()
    api_key = _opt_str(req, "apiKey").strip()
    raw_base = _opt_str(req, "baseUrl").strip()
    if provider_name == "custom" and not raw_base:
        return {"used": False, "reason": "自定义服务商必须填写接口地址（baseUrl）"}
    base_url = raw_base or "https://api.deepseek.com"
    if not api_key and not is_keyless_base_url(base_url):
        return {"used": False, "reason": "未提供 API Key，仅输出静态证据"}
    findings = result.get("findings") or []
    if not findings:
        return {"used": False, "reason": "没有可研判的检测项"}
    model = resolve_model(base_url, _opt_str(req, "model"))
    effective_policy = (policy_text or _opt_str(req, "policy")
                        or result.get("policyForAi") or "")
    links_brief = ""
    links_pub = None
    if req.get("probeLinks"):
        try:
            from privacy_compliance import links as links_mod
            if policy_obj is not None:
                p_obj = policy_obj
            elif effective_policy:
                p_obj = _policy_from_text(effective_policy)
                p_obj.hyperlinks = _sanitize_hyperlinks(req.get("hyperlinks") or req.get("policyHyperlinks"))
            else:
                p_obj = None
            _prog("links", 0, 1, 30, "正在联网核验政策与包内入口链接…")
            links_report = links_mod.probe_policy_links(
                p_obj,
                sdk_text=_opt_str(req, "sdkText"),
                artifact=result,
                max_links=_int_param(req, "maxLinks", 20, lo=0, hi=100),
                timeout=_int_param(req, "linkTimeout", 8, lo=1, hi=60),
                progress=(lambda d, t, m: _prog(
                    "links", d, t, 30 + (15 * d / max(1, t)), m
                )) if progress_cb else None,
                cancel_event=cancel_event,
            )
            links_brief = links_mod.format_links_brief(links_report)
            links_pub = links_mod.public_report(links_report)
        except AiCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _log("[artifact] 链接核验失败：", exc)
    try:
        tid = _opt_str(req, "templateId").strip() or None
        rules_by_no = {r.no: r for r in engine_mod.load_rules(platform, template_id=tid)}
        _prog("ai", 0, 1, 46, "正在调用包侧 AI 研判（%s）…" % (model or base_url))
        ai_judge.adjudicate(
            result, platform, findings, rules_by_no,
            api_key=api_key,
            base_url=base_url,
            model=model,
            standard=_opt_str(req, "standard") or "strict",
            policy_brief=_opt_str(req, "reportStandard"),
            policy_text=effective_policy,
            links_brief=links_brief,
            max_findings=_int_param(req, "maxFindings", 60, lo=1, hi=300),
            progress=(lambda d, t, m: _prog(
                "ai", d, t, 46 + (49 * d / max(1, t)), "包侧 AI 研判：" + m
            )) if progress_cb else None,
            cancel_event=cancel_event,
        )
        stats = ai_judge.summarize(findings)
        result["findings"] = findings
        out = {"used": stats["aiJudged"] > 0, "model": model, **stats}
        if links_pub:
            out["links"] = links_pub
        return out
    except AiCancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - 降级必须如实上报
        _log("[artifact] ai judge failed:", exc)
        for f in findings:
            f.setdefault("aiNote", "AI 研判失败，已保留静态证据")
        return {"used": False, "model": model, "reason": "AI 研判失败：%s" % str(exc)[:200]}


def cmd_artifact_ai(req, progress_cb=None, cancel_event=None):
    """对「已解析的安装包」补跑 AI 研判 —— 让政策与包的先后顺序不再有影响。

    之前只有解析那一次机会：先解析包、后导入政策，就再也无法把两者交叉
    核对；用户反馈的「用这个 apk 分析的时候 AI 研判就用不了」就是这条断链。
    入参：artifact（cmd_artifact_parse 的返回，原样回传）+ 政策（policy 或
    policyBase64/policyName）+ apiKey/baseUrl/model/standard/reportStandard。
    """
    from privacy_compliance.ai import AiCancelledError
    artifact = req.get("artifact") if isinstance(req.get("artifact"), dict) else None
    if not artifact:
        raise ValueError("缺少 artifact（先解析安装包，再把解析结果传回来）")
    from beta_package_analysis import judge as judge_mod
    platform = (_opt_str(req, "platform") or (artifact.get("platform") if isinstance(artifact.get("platform"), str) else "")
                or _guess_platform(artifact))
    if judge_mod.platform_mismatch(artifact, platform):
        detected = _guess_platform(artifact)
        if detected:
            platform = detected
    policy = _opt_str(req, "policy")
    policy_obj = None
    policy_error = ""
    if not policy and _opt_str(req, "policyBase64"):
        try:
            policy_obj = _policy_obj_from_upload(_opt_str(req, "policyBase64"),
                                                 _opt_str(req, "policyName") or "policy.docx")
            policy = policy_obj.full_text or ""
        except Exception as exc:  # noqa: BLE001
            policy_error = str(exc)[:200]
            _log("[artifact/ai] 政策文件解析失败：", exc)
    result = dict(artifact)
    cur_sig = _policy_sig(policy)
    if policy and _artifact_has_raw_facts(result) and (
        not artifact.get("crossChecked")
        or str(artifact.get("platform") or "") != str(platform)
        or (artifact.get("crossPolicySig") or "") != cur_sig
    ):
        try:
            re_evaluated = judge_mod.evaluate(result, platform, policy=policy)
            if re_evaluated is not None:
                result["findings"] = re_evaluated
                result["crossPolicySig"] = cur_sig
                result["crossChecked"] = True
        except Exception as exc:  # noqa: BLE001
            _log("[artifact/ai] 重新执行静态交叉核对失败：", exc)
    findings = result.get("findings") or []
    if not findings:
        return {"ok": True, "platform": platform, "findings": [], "ai": {"used": False,
                "reason": "这个包还没有检测项，请先解析安装包"},
                "crossChecked": bool(result.get("crossChecked")),
                "crossPolicySig": result.get("crossPolicySig") or "",
                "aiCrossChecked": False}
    try:
        ai = _artifact_ai(
            result, platform, req, policy_text=policy, policy_obj=policy_obj,
            progress_cb=progress_cb, cancel_event=cancel_event,
        )
    except AiCancelledError:
        return {"ok": False, "code": "cancelled", "cancelled": True, "error": "已取消解析"}
    if policy_error:
        ai["policyError"] = policy_error
    if policy:
        result["crossChecked"] = True
        result["crossPolicySig"] = cur_sig
    try:
        stats = judge_stats(result.get("findings") or [])
    except Exception as exc:  # noqa: BLE001 - 统计失败不能丢掉 AI 研判结果
        _log("[artifact/ai] 统计失败，沿用解析时的统计：", exc)
        stats = artifact.get("judgeStats") or {}
    return {"ok": True, "platform": platform, "findings": result.get("findings") or [],
            "judgeStats": stats, "ai": ai,
            "crossChecked": bool(result.get("crossChecked")),
            "crossPolicySig": result.get("crossPolicySig") or "",
            "aiCrossChecked": bool(policy and ai.get("used"))}


def judge_stats(findings):
    """补跑 AI 后重算包侧统计（不重新 import judge，避免重复加载规则）。"""
    from beta_package_analysis import judge as judge_mod
    return judge_mod.summarize(findings)


def _policy_obj_from_upload(b64, name):
    """把前端传来的政策文件（docx/pdf/txt/md）解成 Policy 对象，用完即删临时文件。"""
    import base64
    name = os.path.basename(name or "policy.docx")
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_UPLOAD_EXT:
        raise ValueError("不支持的政策文件格式 %s" % (ext or "(无扩展名)"))
    data = base64.b64decode((b64 or "").split(",")[-1])
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    path = os.path.join(UPLOAD_DIR, _safe_tmp_name(name, "artifact"))
    with open(path, "wb") as f:
        f.write(data)
    try:
        p = load_policy(path)
        p.path = ""
        return p
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _policy_text_from_upload(b64, name):
    """把前端传来的政策文件（docx/pdf/txt/md）解成纯文本，供包侧交叉核对。"""
    return _policy_obj_from_upload(b64, name).full_text or ""


def _guess_platform(result):
    """按解析出的格式猜平台口径，用户没指定时用。"""
    fmt = (result.get("format") or "").lower()
    if fmt == "ipa":
        return "ios"
    if fmt == "hap":
        return "harmony"
    if fmt in ("apk", "wxapkg", "zip"):
        return "android" if fmt != "wxapkg" else "miniapp"
    return "android"


# ---------------------------------------------------------------------------
# beta 包解析开关
# ---------------------------------------------------------------------------

def cmd_beta(req):
    """读 / 写 Beta 包解析开关。

    不带 enabled 字段（或 enabled 为 null）= 只读当前状态；带 enabled = 写入并回读。
    状态落磁盘（~/.privacy-compliance/beta.json）而不是进程内存，
    这样 DSH 插件与本地 Web 服务两个进程看到的是同一个开关，
    切完也不用重启插件。
    """
    from privacy_compliance import flag as flag_mod
    if "enabled" in req and req.get("enabled") is not None:
        state = flag_mod.set_enabled(req.get("enabled"))
    else:
        state = flag_mod.is_enabled()
    return {"ok": True, "enabled": bool(state.get("enabled")), **state}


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
    # "app" 是历史的 Android/iOS 混排口径，保留只为兼容旧项目存档；
    # 新报告用 android / ios 两个独立口径（规则库措辞按平台改写）。
    for plat in ("weixin", "gzghao", "zhifubao", "miniapp", "harmony",
                 "android", "ios", "app"):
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
    """前端上传的 base64 政策文件解析完毕后立即删除临时文件，避免残留客户资料。"""
    import base64
    name = os.path.basename(_opt_str(req, "fileName") or "policy.docx")
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_UPLOAD_EXT:
        return _err("不支持的文件格式 %s，请上传 %s"
                     % (ext or "(无扩展名)", " / ".join(ALLOWED_UPLOAD_EXT)))
    blob = _opt_str(req, "fileBase64")
    if not blob:
        return _err("文件内容为空")
    try:
        data = base64.b64decode(blob.split(",")[-1])
    except Exception as exc:
        return _err("文件解码失败：" + str(exc))
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    path = os.path.join(UPLOAD_DIR, _safe_tmp_name(name, "upload"))
    with open(path, "wb") as f:
        f.write(data)
    try:
        summary = cmd_policy({"path": path})
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    return summary


def cmd_test_model(req):
    """探一下 baseUrl + apiKey + model 能不能通，返回一条真实回复。

    模型名可以留空：这时按 baseUrl 用该服务商的快速档去试，省得用户为了
    测个 Key 还得先记住某个具体模型名。
    """
    from privacy_compliance.providers import normalize_base_url
    provider = _opt_str(req, "provider").strip().lower()
    base_url = normalize_base_url(_opt_str(req, "baseUrl"))
    api_key = _opt_str(req, "apiKey").strip()
    if provider == "custom" and not base_url:
        return _err("自定义服务商请先填 baseUrl（例如 https://your-gateway/v1）")
    if not base_url:
        return _err("请先填 baseUrl（例如 https://api.deepseek.com）")
    from privacy_compliance.ai import DeepSeekClient, AiError, resolve_model
    model = _opt_str(req, "model").strip() or resolve_model(base_url, "")
    if not model:
        return _err("该接口地址没预置默认模型，请手填模型名")
    try:
        client = DeepSeekClient(base_url=base_url, api_key=api_key, model=model, timeout=40)
        reply = client.chat([{"role": "user", "content": "只回四个字：连接正常"}],
                            max_tokens=64, json_mode=False)
    except AiError as exc:
        return _err(str(exc))
    except Exception as exc:
        return _err(str(exc)[:400])
    return {"ok": True, "model": model, "baseUrl": base_url,
            "reply": (reply or "").strip()[:120]}


def cmd_list_models(req):
    """拉取该服务商当前可用的模型列表，供界面下拉选择。

    分三层兜底，保证用户任何情况下都能选到东西：
      1. 服务商 /models 真实返回    → source="remote"
      2. 服务商没给（无此接口/无权限/网络不通）→ 退回 providers.py 预置 → source="preset"
      3. 两边都没有（自定义网关）  → 空列表 + 明确提示手填 → source="empty"
    """
    from privacy_compliance.providers import PROVIDERS, normalize_base_url, provider_for_base_url
    from privacy_compliance.ai import list_models

    base_url = normalize_base_url(_opt_str(req, "baseUrl"))
    api_key = _opt_str(req, "apiKey").strip()
    provider = _opt_str(req, "provider").strip()
    preset = PROVIDERS.get(provider) or {}
    if not base_url:
        base_url = (preset.get("baseUrl") or "").strip()
    # 手改过 baseUrl 时以地址为准找回服务商：否则 preset_models 为空，
    # 远程拉取一失败就只能回「请手填」，明明认得出的快速档也白丢了。
    if not preset:
        preset = provider_for_base_url(base_url) or {}

    preset_models = list(preset.get("models") or [])
    # defaultModel 一并返回：界面拉完列表可以直接把「快速档」预选上，
    # 而不是拿 models[0]（预置数组的第一项未必是最便宜的那个）。
    default_model = (preset.get("default") or "").strip()
    if not base_url:
        return {"ok": True, "models": preset_models, "source": "preset" if preset_models else "empty",
                "note": "未填 baseUrl，只能给出预置模型名。"}

    result = list_models(api_key, base_url=base_url,
                         timeout=_int_param(req, "timeout", 20, lo=1, hi=120))
    if result.get("ok") and result.get("models"):
        # 服务商返回的列表未必包含预置的特殊模型名（如 deepseek-reasoner 在老账号上），
        # 合并去重，让用户既能选到新的也能选到惯用的。
        merged = list(result["models"])
        for m in preset_models:
            if m not in merged:
                merged.append(m)
        return {"ok": True, "models": merged, "source": "remote",
                "count": len(result["models"]), "baseUrl": base_url,
                "defaultModel": default_model if default_model in merged else "",
                "note": "已从服务商拉取 %d 个模型。" % len(result["models"])}

    # 拉取失败：给出预置列表，同时把失败原因带回去。
    # 提示必须指向真实原因——网络不通和「没这个接口」是两种完全不同的处理方式，
    # 一句话糊过去会让用户以为是服务商不支持。
    err = result.get("error") or "服务商未返回模型列表"
    out = {"ok": True, "models": preset_models,
           "source": "preset" if preset_models else "empty",
           "baseUrl": base_url, "error": err,
           "defaultModel": default_model if default_model in preset_models else ""}
    if not preset_models:
        if "404" in err:
            out["note"] = "该服务商没有 /models 接口，请直接在模型名里手填。"
        elif "401" in err or "403" in err:
            out["note"] = "Key 无效或没有列模型的权限，请直接手填模型名。"
        else:
            out["note"] = "拉不到模型列表（%s），请直接手填模型名。" % err[:80]
    else:
        out["note"] = "拉取失败，已列出预置模型名；也可直接手填。原因：%s" % err[:80]
    return out


def cmd_health(req):
    """界面启动时读一次：版本、解释器、导出目录、可选服务商。

    两个宿主（本地 Web 服务 / DSH 插件）都调这一个，避免「面板显示 undefined」。
    """
    from privacy_compliance.providers import PROVIDERS
    out = _opt_str(req, "outDir").strip() or os.path.join(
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
    pid = (_opt_str(req, "id") or _opt_str(req, "pid")).strip()
    rec = store.load(pid) if pid else None
    if rec is None:
        return _err("项目不存在", code="not-found")
    return {"ok": True, "project": rec}


def cmd_project_save(req):
    from privacy_compliance import projects as store
    pid = _opt_str(req, "id").strip()
    rec = store.patch(pid, req) if pid else store.save(req)
    return {"ok": True, "id": rec["id"], "updatedAt": rec["updatedAt"]}


def cmd_project_delete(req):
    from privacy_compliance import projects as store
    pid = (_opt_str(req, "id") or _opt_str(req, "pid")).strip()
    return {"ok": True, "deleted": store.delete(pid) if pid else False}


def cmd_project_batch_delete(req):
    from privacy_compliance import projects as store
    ids = req.get("ids") if isinstance(req, dict) else None
    if not isinstance(ids, list) or not ids:
        return _err("请选择要删除的项目")
    res = store.batch_delete(ids)
    out = {"ok": True}
    out.update(res)
    return out


def cmd_project_batch_move(req):
    from privacy_compliance import projects as store
    ids = req.get("ids") if isinstance(req, dict) else None
    if not isinstance(ids, list) or not ids:
        return _err("请选择要移动的项目")
    group_date = req.get("groupDate") if "groupDate" in req else None
    folder = req.get("folder") if "folder" in req else None
    try:
        res = store.batch_move(ids, group_date=group_date, folder=folder)
    except ValueError as exc:
        return _err(str(exc))
    out = {"ok": True}
    out.update(res)
    return out


def cmd_fetch_url(req):
    """把一个公网网页抓成纯文本（用于第三方 SDK 清单网址）。"""
    from privacy_compliance.fetch import fetch_text
    try:
        return fetch_text(_opt_str(req, "url"))
    except ValueError as exc:
        return _err(str(exc))


def cmd_probe_links(req):
    """主动探测隐私政策/SDK 清单内的链接可达性并分析对端正文。"""
    from privacy_compliance import links as links_mod
    policy = None
    if _opt_str(req, "text") or _opt_str(req, "path") or _opt_str(req, "fileBase64"):
        policy = _policy_from_request(req)
    sdk_text = _opt_str(req, "sdkText")
    artifact = req.get("artifact") if isinstance(req.get("artifact"), dict) else None
    report = links_mod.probe_policy_links(
        policy,
        sdk_text=sdk_text,
        artifact=artifact,
        max_links=_int_param(req, "maxLinks", 20, lo=0, hi=100),
        timeout=_int_param(req, "linkTimeout", 8, lo=1, hi=60),
    )
    return {"ok": True, "links": links_mod.public_report(report)}


def cmd_check_update(req):
    """检查 GitHub 仓库是否存在新版本（带 6 小时本地缓存，离线平滑降级）。"""
    from privacy_compliance import updater as updater_mod
    return updater_mod.check_update(
        force=bool(req.get("force")),
        root=ROOT,
        timeout=_int_param(req, "timeout", 6, lo=1, hi=30),
    )


def cmd_templates(_req):
    from privacy_compliance import custom_templates as ct
    return {
        "ok": True,
        "dir": ct.templates_dir(),
        "templates": ct.list_templates(),
        "bases": ct.list_bases(),
        "builtins": ct.list_builtins(),
    }


def cmd_template_base_save(req):
    from privacy_compliance import custom_templates as ct
    from privacy_compliance import engine as engine_mod
    try:
        base = ct.save_base(req)
        engine_mod.clear_rules_cache()
        return {"ok": True, "base": base}
    except FileNotFoundError as exc:
        return _err(str(exc), code="not-found")
    except ValueError as exc:
        return _err(str(exc))


def cmd_template_base_delete(req):
    from privacy_compliance import custom_templates as ct
    from privacy_compliance import engine as engine_mod
    bid = (_opt_str(req, "id") or _opt_str(req, "baseId")).strip()
    deleted = ct.delete_base(bid) if bid else False
    if deleted:
        engine_mod.clear_rules_cache()
    return {"ok": True, "deleted": deleted}


def cmd_template_get(req):
    from privacy_compliance import custom_templates as ct
    builtin = _opt_str(req, "builtin").strip()
    if builtin:
        plat = ct.normalize_base_platform(builtin)
        return {
            "ok": True,
            "builtin": plat,
            "label": ct.BUILTIN_LABEL_MAP.get(plat, plat),
            "items": ct.builtin_catalog(plat),
        }
    tid = (_opt_str(req, "id") or _opt_str(req, "templateId")).strip()
    if not tid:
        return _err("缺少模板 id")
    tpl = ct.get_template(tid)
    if tpl is None:
        return _err("自定义模板不存在", code="not-found")
    return {"ok": True, "template": tpl}


def cmd_template_save(req):
    from privacy_compliance import custom_templates as ct
    from privacy_compliance import engine as engine_mod
    try:
        tpl = ct.save_template(req)
        engine_mod.clear_rules_cache()
        return {"ok": True, "template": tpl}
    except FileNotFoundError as exc:
        return _err(str(exc), code="not-found")
    except ValueError as exc:
        return _err(str(exc))


def cmd_template_delete(req):
    from privacy_compliance import custom_templates as ct
    from privacy_compliance import engine as engine_mod
    tid = (_opt_str(req, "id") or _opt_str(req, "templateId")).strip()
    deleted = ct.delete_template(tid) if tid else False
    if deleted:
        engine_mod.clear_rules_cache()
    return {"ok": True, "deleted": deleted}


def cmd_template_upload_file(req):
    import base64
    from privacy_compliance import custom_templates as ct
    from privacy_compliance import engine as engine_mod
    kind = _opt_str(req, "kind").strip().lower()
    file_name = _opt_str(req, "fileName").strip()
    blob = _opt_str(req, "fileBase64")
    if not blob:
        return _err("文件内容为空")
    try:
        raw = base64.b64decode(blob.split(",", 1)[-1], validate=False)
    except Exception as exc:
        return _err("文件解码失败：" + str(exc))
    if not raw:
        return _err("文件内容为空")
    preview_only = bool(req.get("previewOnly")) or kind == "items"
    base_plat = ct.normalize_base_platform(_opt_str(req, "basePlatform") or "weixin")
    merge_rules = True if req.get("mergeRules") is None else bool(req.get("mergeRules"))
    tid = (_opt_str(req, "id") or _opt_str(req, "templateId")).strip()
    existing_items = None
    if tid:
        cur_tpl = ct.get_template(tid)
        if cur_tpl:
            base_plat = cur_tpl.get("basePlatform") or base_plat
            existing_items = cur_tpl.get("items")
    try:
        if preview_only:
            items, stats = ct.parse_imported_items(
                file_name, raw, base_platform=base_plat,
                existing_items=existing_items, merge_rules=merge_rules,
            )
            return {"ok": True, "items": items, "stats": stats, "fileName": os.path.basename(file_name)}
        if not tid:
            return _err("请先选择或创建自定义模板")
        tpl = ct.upload_template_file(
            tid, kind, file_name, raw,
            sync_items=bool(req.get("syncItems")),
            merge_rules=merge_rules,
        )
        engine_mod.clear_rules_cache()
        return {"ok": True, "template": tpl, "importStats": tpl.get("importStats")}
    except FileNotFoundError as exc:
        return _err(str(exc), code="not-found")
    except ValueError as exc:
        return _err(str(exc))


def cmd_template_reset_file(req):
    from privacy_compliance import custom_templates as ct
    tid = (_opt_str(req, "id") or _opt_str(req, "templateId")).strip()
    kind = _opt_str(req, "kind").strip().lower()
    try:
        tpl = ct.reset_template_file(tid, kind)
        return {"ok": True, "template": tpl}
    except FileNotFoundError as exc:
        return _err(str(exc), code="not-found")
    except ValueError as exc:
        return _err(str(exc))


def cmd_template_export(req):
    from privacy_compliance import custom_templates as ct
    tid = (_opt_str(req, "id") or _opt_str(req, "templateId")).strip()
    platform = _opt_str(req, "platform").strip()
    kind = (_opt_str(req, "kind") or "json").strip().lower()
    if kind == "json":
        if tid:
            tpl = ct.get_template(tid)
            if tpl is None:
                return _err("自定义模板不存在", code="not-found")
            fn = _safe(tpl.get("name") or tid) + ".json"
            return {"ok": True, "kind": "json", "fileName": fn, "data": tpl}
        plat = ct.normalize_base_platform(platform or "weixin")
        items = ct.builtin_catalog(plat)
        data = {
            "name": ct.BUILTIN_LABEL_MAP.get(plat, plat) + "（内置标准）",
            "basePlatform": plat,
            "items": items,
        }
        return {"ok": True, "kind": "json", "fileName": _safe("builtin_" + plat) + ".json", "data": data}
    try:
        path, fn = ct.resolve_download_file(tpl_id=tid, platform=platform, kind=kind)
        return {"ok": True, "kind": kind, "path": path, "fileName": fn}
    except FileNotFoundError as exc:
        return _err(str(exc), code="not-found")
    except PermissionError as exc:
        return _err(str(exc), code="forbidden")
    except ValueError as exc:
        return _err(str(exc))


COMMANDS = {
    "analyze": cmd_analyze,
    "fetch_url": cmd_fetch_url,
    "probe_links": cmd_probe_links,
    "check_update": cmd_check_update,
    "upload": cmd_upload,
    "test_model": cmd_test_model,
    "list_models": cmd_list_models,
    "health": cmd_health,
    "projects": cmd_projects,
    "project_get": cmd_project_get,
    "project_save": cmd_project_save,
    "project_delete": cmd_project_delete,
    "project_batch_delete": cmd_project_batch_delete,
    "project_batch_move": cmd_project_batch_move,
    "templates": cmd_templates,
    "template_get": cmd_template_get,
    "template_save": cmd_template_save,
    "template_delete": cmd_template_delete,
    "template_base_save": cmd_template_base_save,
    "template_base_delete": cmd_template_base_delete,
    "template_upload_file": cmd_template_upload_file,
    "template_reset_file": cmd_template_reset_file,
    "template_export": cmd_template_export,
    "export": cmd_export,
    "policy": cmd_policy,
    "probe": cmd_probe,
    "beta": cmd_beta,
    "artifact_parse": cmd_artifact_parse,
    "artifact_ai": cmd_artifact_ai,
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
        stream_prog = bool(req.pop("_streamProgress", False))
        fn = COMMANDS[args.command]
        if stream_prog and args.command in ("analyze", "artifact_parse", "artifact_ai"):
            result = fn(req, progress_cb=_emit_stderr_progress)
        else:
            result = fn(req)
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
