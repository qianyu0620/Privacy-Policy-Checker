"""把包内事实交给 AI 研判，产出对照报告标准的结论建议。

为什么需要这一层
----------------
`judge.py` 只能把包内事实摊成「规则号 → 证据 + 方向」，它永远不产结论
（`conclusion` 恒为「待核实」）。这是对的——静态证据证明不了运行时行为。
但检测报告里真正要写的是「符合 / 不符合」，而这件事**静态工具做不到，
人也能从这些事实里读出判断**。差别在于：人知道「申请了 READ_CONTACTS
且代码里有 ContactsContract 查询、隐私政策里只写了『用于服务改进』」属于
不符合，而规则引擎只会把三条事实并列摊开。

这一层就是把这个判断过程交给模型，但**严格约束它的产出形态**：
  * 它只能对**工具已经给出方向**的那些项给建议，不能凭空发明结论；
  * 它必须引用具体事实（权限名、SDK 名、API 名）作为依据；
  * 它产出的仍然只是「建议 + 理由」，最终 conclusion 由人确认——
    因为报告是要签字的，工具不能替人签字。

与 `ai.py` 的分工
-----------------
`ai.py` 研判**政策文本**是否写了某项要求。
这里研判**包内事实**是否满足某项要求。
两者互补：政策没写是「告知缺失」，包里真这么干是「行为违规」，
同一条规则可能两边都有问题，也可能只有一边。

缓存
----
键里必须带包指纹（包名+版本+文件大小）与平台口径。同一个包换平台口径
结论完全不同（iOS 的 184 项和 Android 的 184 项措辞不一样），
共用缓存等于把一份 Android 结论套到 iOS 报告上。
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait as futures_wait
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import judge as judge_mod

# 单批条数：比政策研判小。包内证据每条都很长（权限名+API 名+SDK 采集清单），
# 塞太多会让模型抓不住重点，也更容易漏项。
BATCH_SIZE = 8
MAX_WORKERS = 4
MAX_FINDINGS = 60          # 超过这个数只研判方向最强的，控制成本

SYSTEM_PROMPT = """你是一名移动应用个人信息保护合规检测工程师，正在根据**从安装包中静态提取的事实**，对一款 App 做合规判定。

输入分两部分：
1. 检测项的标题、检测要求、检测标准规范（这是判定依据，来自监管通报口径）；
2. 从包里提取的客观事实：权限声明、Manifest 配置、dex/Mach-O 里的敏感 API 引用、第三方 SDK 指纹、iOS 用途说明、隐私政策入口有无。

你要对每个检测项回答：**基于这些事实，这一项最可能的结论是什么**。

判定纪律（必须严格遵守）：
- 静态事实只能证明「包里存在这个能力/调用点」。它**证明不了**运行时是否真的采集、采集了什么、有没有上传、有没有超出频次。所以凡涉及「实际采集行为」的项，结论只能是「待核实」。
- 只有当**事实本身即构成违规形态**时才能判「不符合」，例如：
  * 权限声明了且代码里有明确调用点，而该能力明显与产品形态无关；
  * Manifest 开了 debuggable、允许明文传输、导出了无权限保护的组件；
  * iOS 用途说明写成「用于改善服务」这类套话（用户看到的就是这句，等于没告知目的）；
  * 政策声称不收集某类信息，但包内存在该能力的明确调用点（政策与实现矛盾）。
- 事实不足、或需要看界面/抓包才能定的，一律「待核实」，并在 reason 里写清**还缺什么**、该怎么测。这个字段会被原样放进报告的「测试过程」，所以要具体、可执行。
- **不要为了凑结论而判不符合。** 一份报告里全是「不符合」等于没有结论。

输出要求：
- evidence 必须引用输入里的具体事实（权限名、类名、方法名、SDK 名称、布尔配置项），不许写「包内存在相关权限」这种空话。
- reason 写成陈述句，可以直接进报告，20~100 字。
- advice 只在不符合/待核实时给，写具体动作（去哪儿点、抓什么包、看什么字段），不要写「建议整改」。
"""


def _client(api_key: str, base_url: str = "https://api.deepseek.com",
            model: str = "", timeout: int = 120,
            cancel_event: Optional[threading.Event] = None):
    from privacy_compliance.ai import DeepSeekClient
    if cancel_event is not None:
        return DeepSeekClient(api_key=api_key, base_url=base_url,
                              model=model, timeout=timeout, cancel_event=cancel_event)
    return DeepSeekClient(api_key=api_key, base_url=base_url,
                          model=model, timeout=timeout)


def _as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _as_list(v: Any) -> List[Any]:
    return v if isinstance(v, list) else []


def package_fingerprint(pkg: Dict[str, Any]) -> str:
    """包指纹：判缓存的键。"""
    pkg = _as_dict(pkg)
    m = _as_dict(pkg.get("manifest"))
    fmt = str(pkg.get("format") or "")
    ident = (pkg.get("bundleId") or pkg.get("package")
             or m.get("package")
             or pkg.get("appId") or pkg.get("name") or "")
    ver = pkg.get("versionName") or m.get("versionName") or ""
    size = pkg.get("size") or 0
    n_items = len(_as_list(pkg.get("entries")) or _as_list(pkg.get("files")))
    hdr = str(pkg.get("header") or "")[:16]
    return "%s|%s@%s#%s#%d#%s" % (fmt, ident, ver, size, n_items, hdr)


def default_report_standard(platform: str) -> str:
    """该口径下，报告判定所依据的法规清单（自动从规则库的 standard 字段抽取）。

    为什么不让调用方每次都手填：检测依据是固定的，184 条的 standard
    字段里已经逐条写了出处。让模型看到这份清单，它就不会拿通用常识
    去判「这条该不该报」，而是按使用者实际写进报告的那套口径判。
    """
    try:
        from privacy_compliance import engine as engine_mod
        rules = engine_mod.load_rules(platform)
    except Exception:
        return ""
    # 同一部规范在规则库里因排版差异存在多个写法
    # （《信息安全技术 个人信息安全规范》有半角空格与不换行空格两种），
    # 直接按原串去重会把同一部法规列两遍，还会把真·高频的那部挤出前列。
    # 归一化只用于去重，展示仍用第一次出现的写法。
    counter: Dict[str, int] = {}
    shown: Dict[str, str] = {}
    for r in rules:
        for name in re.findall(r"《[^》]{2,40}》", getattr(r, "standard", "") or ""):
            key = re.sub(r"\s+", "", name).replace("\u00a0", "")
            counter[key] = counter.get(key, 0) + 1
            shown.setdefault(key, name)
    if not counter:
        return ""
    ranked = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    listed = "、".join(shown[k] for k, _ in ranked[:14])
    return ("本报告判定所依据的法规与标准（按引用频次排序）：%s。\n"
            "判定时以这些文件的具体条款为准；同一条事实若在不同文件下结论不同，"
            "以更具体的条款为准，并在 reason 里点明依据的是哪一份。" % listed)


def _facts_block(pkg: Dict[str, Any], platform: str) -> str:
    """把包内事实压成模型能读的一段。

    刻意不用 JSON：模型读 JSON 时会开始「解释字段」而不是「判断问题」，
    而且大括号会让它忍不住在输出里也带一层结构。
    """
    pkg = _as_dict(pkg)
    m = _as_dict(pkg.get("manifest"))
    lines: List[str] = []

    ident = (pkg.get("bundleId") or m.get("package") or pkg.get("package")
             or pkg.get("appId") or pkg.get("name") or "未知")
    ver = pkg.get("versionName") or m.get("versionName") or ""
    lines.append("包名：%s%s" % (ident, ("　版本：" + str(ver)) if ver else ""))
    lines.append("平台口径：%s" % platform)

    sig = _as_dict(pkg.get("signature"))
    if sig and (sig.get("signatureInfo") or sig.get("summary")):
        subject = sig.get("signatureInfo") or ""
        extra = sig.get("summary") or ""
        lines.append("签名证书：%s%s" % (subject or "-", ("（" + str(extra) + "）") if extra else ""))
        if sig.get("error"):
            lines.append("签名校验说明：%s（本工具只读证书，不验签）" % sig["error"])
    elif sig.get("error"):
        lines.append("签名：未读到证书（%s）" % sig["error"])

    perms = [str(p) for p in (_as_list(pkg.get("permissions")) or _as_list(m.get("permissions"))) if p]
    if perms:
        lines.append("声明权限 %d 项：%s" % (len(perms), "、".join(
            p.rsplit(".", 1)[-1] for p in perms[:40])
            + ("…" if len(perms) > 40 else "")))

    flags = []
    for key, label in (("debuggable", "debuggable=true"),
                       ("allowBackup", "allowBackup=true"),
                       ("usesCleartextTraffic", "usesCleartextTraffic=true"),
                       ("atsAllowsArbitraryLoads", "ATS 允许任意明文加载")):
        if pkg.get(key) or m.get(key):
            flags.append(label)
    if pkg.get("networkSecurityConfig") or m.get("networkSecurityConfig"):
        flags.append("配置了 networkSecurityConfig")
    if flags:
        lines.append("危险配置：" + "、".join(flags))

    comps = [c for c in (_as_list(pkg.get("components")) or _as_list(m.get("components"))) if isinstance(c, dict)]
    exported = [c for c in comps if c.get("exported") and not c.get("permission")]
    if exported:
        lines.append("导出且无权限保护的组件 %d 个：%s" % (
            len(exported), "、".join(str(c.get("name")) for c in exported[:8])))

    refs = [r for r in _as_list(_as_dict(pkg.get("apiRefs")).get("hits")) if isinstance(r, dict)]
    if refs:
        lines.append("敏感 API 引用 %d 类：" % len(refs))
        for r in refs[:30]:
            lines.append("  · %s（%s），涉及%s，出现 %s 次"
                         % (r.get("marker"), r.get("label"),
                            r.get("info"), r.get("count")))

    used = [u for u in _as_list(pkg.get("usage")) if isinstance(u, dict)]
    if used:
        lines.append("iOS 用途说明 %d 条：" % len(used))
        for u in used[:20]:
            lines.append("  · %s：%s" % (u.get("key"), str(u.get("text") or "")[:80]))
    missing = [u for u in _as_list(pkg.get("missingUsage")) if isinstance(u, dict)]
    if missing:
        lines.append("未声明的用途说明 %d 条：%s" % (
            len(missing), "、".join(str(u.get("key")) for u in missing[:12])))

    caps = [c for c in _as_list(pkg.get("capabilities")) if isinstance(c, dict)]
    if caps:
        cfg_decl = [str(x) for x in _as_list(_as_dict(pkg.get("appConfig")).get("requiredPrivateInfos"))]
        if cfg_decl:
            lines.append("隐私接口引用 %d 个；app-config 声明 requiredPrivateInfos：%s"
                         % (len(caps), "、".join(cfg_decl)))
        else:
            lines.append("隐私接口引用 %d 个；app-config 未声明 requiredPrivateInfos"
                         % len(caps))
        for c in caps[:25]:
            mark = {True: "已声明", False: "未声明", None: "无对照"}.get(
                c.get("declared"), "无对照")
            lines.append("  · %s（%s，出现 %s 次，%s）"
                         % (c.get("api"), c.get("infoType"), c.get("count"), mark))

    tp = _as_list(pkg.get("thirdParty"))
    if tp:
        lines.append("小程序三方库痕迹 %d 个：%s" % (
            len(tp), "、".join(str(t.get("name") if isinstance(t, dict) else t) for t in tp[:15])))

    pages = _as_list(pkg.get("policyPages"))
    if pages:
        lines.append("政策页面：%s" % "、".join(str(x) for x in pages[:5]))
    elif pkg.get("format") == "wxapkg":
        lines.append("政策页面：包内未找到隐私政策页面")

    cfg = _as_dict(pkg.get("appConfig"))
    if _as_list(cfg.get("pages")):
        lines.append("页面数：%s；入口：%s" % (
            len(_as_list(cfg.get("pages"))), cfg.get("entryPagePath") or "-"))
    perm = _as_dict(cfg.get("permission"))
    if perm:
        lines.append("app-config permission 段：%s" % "、".join(str(k) for k in list(perm)[:10]))

    fws = [str(x) for x in _as_list(pkg.get("thirdPartyFrameworks")) if x]
    if fws:
        lines.append("第三方框架：%s" % "、".join(fws[:20]))

    rr_apis = _as_list(pkg.get("requiredReasonAPIs"))
    if rr_apis:
        lines.append("iOS 隐私清单 Required Reason API：%s" % "、".join(str(x) for x in rr_apis[:15]))
    p_col = [c for c in _as_list(pkg.get("privacyCollected")) if isinstance(c, dict)]
    if p_col:
        col_labels = []
        for c in p_col[:20]:
            cats = "、".join(str(x) for x in _as_list(c.get("categories"))) or str(c.get("name") or c.get("type") or "")
            if not cats:
                continue
            tags = []
            if c.get("tracking"):
                tags.append("跟踪")
            if c.get("linked"):
                tags.append("关联身份")
            col_labels.append(cats + ("(%s)" % "/".join(tags) if tags else ""))
        if col_labels:
            lines.append("iOS 隐私清单声明收集：%s" % "、".join(col_labels))
    t_domains = _as_list(pkg.get("trackingDomains"))
    if t_domains:
        lines.append("iOS 隐私清单跟踪域名：%s" % "、".join(str(x) for x in t_domains[:10]))

    entry = _as_dict(pkg.get("policyEntry"))
    if entry and not entry.get("error"):
        if entry.get("hasEntry"):
            urls = [str(u) for u in _as_list(entry.get("urls")) if u]
            lines.append("隐私政策入口：包内检出（%s）"
                         % ("、".join(urls[:3]) if urls else "含隐私政策字样，无链接"))
        else:
            lines.append("隐私政策入口：包内未检出任何痕迹")

    sdks = judge_mod._detect_sdks(judge_mod._facts(pkg), platform)  # noqa: SLF001
    if sdks:
        lines.append("第三方 SDK %d 个：" % len(sdks))
        for s in sdks[:25]:
            lines.append("  · %s（%s，%s）采集：%s"
                         % (s.get("name") or s.get("id"), s.get("vendor") or "-",
                            s.get("category") or "-",
                            "、".join((s.get("collects") or [])[:6]) or "未标注"))

    # v2.1：DEX 调用链、自启动信号、Mach-O 符号、小程序隐私配置与网络端点
    dg = _as_dict(pkg.get("dexGraph"))
    chains = [c for c in _as_list(dg.get("callChains")) if isinstance(c, dict)]
    if chains:
        lines.append("DEX 敏感调用链 %d 条：" % len(chains))
        for ch in chains[:15]:
            owner = str(ch.get("owner") or "app")
            tag = "[SDK:%s]" % owner[4:] if owner.startswith("sdk:") else "[App]"
            lines.append("  · %s %s（%s）" % (tag, ch.get("chain") or "", ch.get("label") or ""))
    ast = _as_dict(pkg.get("autoStart"))
    if ast.get("hasSignals"):
        ap = _as_list(ast.get("permissions"))
        ac = [c for c in _as_list(ast.get("components")) if isinstance(c, dict)]
        asc = [s for s in _as_list(ast.get("schedulingCalls")) if isinstance(s, dict)]
        parts = []
        if ap:
            parts.append("权限:" + "、".join(str(x).rsplit(".", 1)[-1] for x in ap[:5]))
        if ac:
            parts.append("组件:" + "、".join(str(x.get("name") or "") for x in ac[:4]))
        if asc:
            parts.append("调度:" + "、".join(str(x.get("api") or "") for x in asc[:4]))
        if parts:
            lines.append("自启动/后台调度线索：" + "；".join(parts))
    mc = _as_dict(pkg.get("macho"))
    msyms = [s for s in _as_list(mc.get("sensitiveSymbols")) if isinstance(s, dict)]
    if msyms:
        lines.append("Mach-O 敏感符号/选择器 %d 项：" % len(msyms))
        for s in msyms[:15]:
            lines.append("  · %s（%s，%s）" % (s.get("symbol") or "", s.get("source") or "", s.get("label") or ""))
    # v2.2：加固壳/跨端框架、业务功能画像、国内 SDK 合规前置门禁与启动期初始化风险
    packer = _as_dict(pkg.get("packer"))
    if packer.get("packed") or _as_list(packer.get("frameworks")):
        pparts = []
        if _as_list(packer.get("packers")):
            pparts.append("加固壳:" + "、".join(str(x) for x in _as_list(packer.get("packers"))[:4]))
        if _as_list(packer.get("frameworks")):
            pparts.append("跨端框架:" + "、".join(str(x) for x in _as_list(packer.get("frameworks"))[:5]))
        if _as_list(packer.get("crossPlatformApis")):
            pparts.append("跨端敏感通道:" + "、".join(str(x) for x in _as_list(packer.get("crossPlatformApis"))[:6]))
        if pparts:
            lines.append("架构与加固：" + "；".join(pparts))
    pierce = _as_dict(pkg.get("pierce"))
    if pierce:
        p_info = []
        if pierce.get("realApplication"):
            p_info.append("还原原始Application:%s" % pierce["realApplication"])
        if _as_list(pierce.get("sdkIds")):
            p_info.append("破壳还原SDK:%s" % "、".join(str(x) for x in _as_list(pierce["sdkIds"])[:8]))
        if _as_list(pierce.get("hiddenDex")):
            p_info.append("伪装/嵌套DEX:%d个" % len(_as_list(pierce["hiddenDex"])))
        if int(pierce.get("nativeDomainsCount") or 0) > 0:
            p_info.append("原生SO域名:%d个" % int(pierce["nativeDomainsCount"]))
        if p_info:
            lines.append("静态破壳线索：" + "；".join(p_info))
    feats = [f for f in _as_list(pkg.get("features")) if isinstance(f, dict)]
    if feats:
        lines.append("提取的业务功能画像 %d 项：" % len(feats))
        for ft in feats[:15]:
            shake = " [疑似摇一摇广告]" if ft.get("hasShakeSignal") else ""
            lines.append("  · %s%s：%s" % (ft.get("name") or ft.get("id") or "", shake, str(ft.get("summary") or "")[:120]))
    gates = [
        g for g in (_as_list(_as_dict(pkg.get("dexGraph")).get("sdkComplianceGates")) + _as_list(_as_dict(pkg.get("macho")).get("sdkComplianceGates")))
        if isinstance(g, dict)
    ]
    if gates:
        lines.append("国内 SDK 合规前置门禁核查：")
        for g in gates[:10]:
            lines.append("  · %s [%s]：%s" % (g.get("sdkName") or g.get("sdkId") or "", g.get("status") or "", str(g.get("detail") or "")[:120]))
    early = [e for e in _as_list(_as_dict(pkg.get("dexGraph")).get("earlyInitRisks")) if isinstance(e, dict)]
    if early:
        lines.append("Application 启动期敏感调用 %d 条：" % len(early))
        for er in early[:8]:
            lines.append("  · %s（%s）" % (er.get("chain") or "", er.get("label") or ""))

    pcfg = _as_dict(pkg.get("privacyConfig"))
    if pcfg:
        upc = pcfg.get("usePrivacyCheck")
        role = str(pkg.get("packageRole") or "miniapp")
        parts_n = int(pkg.get("parts") or 1)
        lines.append("小程序隐私配置（类型=%s，分包数=%d）：__usePrivacyCheck__=%s，agreePrivacyAuthorization=%s，privacy.json=%s" % (
            role, parts_n,
            "未配置" if upc is None else ("true" if upc else "false"),
            "有" if pcfg.get("hasAgreeButton") else "无",
            "有" if pcfg.get("hasPrivacyJson") else "无",
        ))
    pdetails = [d for d in _as_list(cfg.get("pluginsDetail")) if isinstance(d, dict)]
    if pdetails:
        lines.append("引用微信小程序插件 %d 个：%s" % (
            len(pdetails),
            "、".join("%s(%s)" % (d.get("name") or d.get("alias") or "-", d.get("provider") or "-") for d in pdetails[:10]),
        ))
    emb_list = [str(x) for x in _as_list(cfg.get("embeddedAppIdList")) if x]
    if emb_list:
        lines.append("半屏嵌入小程序 %d 个：%s" % (len(emb_list), "、".join(emb_list[:10])))
    bg_modes = [str(x) for x in _as_list(cfg.get("requiredBackgroundModes")) if x]
    if bg_modes:
        lines.append("后台运行模式：%s" % "、".join(bg_modes))
    wcomps = [str(x) for x in _as_list(pkg.get("wxmlComponents")) if x]
    if wcomps:
        lines.append("敏感 WXML 组件：%s" % "、".join(wcomps))
    wx_chains = [c for c in _as_list(pkg.get("callChains")) if isinstance(c, dict)]
    if wx_chains:
        lines.append("小程序调用链线索（模块@时机 -> 接口(参数) -> 流向，共 %d 条）：" % len(wx_chains))
        for wc in wx_chains[:15]:
            lines.append("  · %s" % str(wc.get("chain") or "")[:160])
    mrisks = _as_dict(pkg.get("miniappRisks"))
    if mrisks:
        eu = _as_list(mrisks.get("earlyUngatedCalls"))
        pl = _as_list(mrisks.get("pollingCalls"))
        fs = _as_list(mrisks.get("forcedOpenSetting"))
        sk = _as_list(mrisks.get("sensitiveStorageKeys"))
        jj = _as_list(mrisks.get("jsJumpTargets"))
        vp = _as_list(mrisks.get("vagueAuthPrompts"))
        rparts = []
        if eu: rparts.append("启动/首屏未门禁调用 %d 处" % len(eu))
        if pl: rparts.append("定时器轮询 %d 处" % len(pl))
        if fs: rparts.append("拒绝后强制引导授权 %d 处" % len(fs))
        if sk: rparts.append("敏感本地缓存 %d 项" % len(sk))
        if jj: rparts.append("代码跳转小程序 %d 个" % len(jj))
        if vp: rparts.append("模糊授权用途 %d 处" % len(vp))
        if rparts:
            lines.append("小程序调用行为风险：" + "｜".join(rparts))
    eps = _as_dict(pkg.get("endpoints"))
    http_urls = [str(u) for u in _as_list(eps.get("httpUrls")) if u]
    domains = [str(d) for d in _as_list(eps.get("domains")) if d]
    if http_urls:
        lines.append("明文 HTTP 端点 %d 个：%s" % (len(http_urls), "、".join(http_urls[:6])))
    if domains:
        lines.append("包内网络域名（前 15 个）：%s" % "、".join(domains[:15]))
    return "\n".join(lines)


def _item_block(f: Dict[str, Any]) -> str:
    ev = f.get("evidence") or []
    return ("【%s】%s\n"
            "检测要求：%s\n"
            "检测标准规范：%s\n"
            "工具给出的方向：%s（置信度 %s）\n"
            "已提取的事实：\n%s\n"
            ) % (
        f["no"], f.get("title") or "",
        _clip(f.get("requirement") or "", 300),
        _clip(f.get("standard") or "", 300),
        f.get("suggested") or "需实测", f.get("confidence") or "-",
        "\n".join("  - " + str(e) for e in ev[:6]) or "  - （无）",
    )


def _clip(s: str, n: int) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def _clip_sentence(s: str, n: int) -> str:
    """按句末/子句边界安全截断，避免从句子中间硬切断。"""
    s = (s or "").strip()
    if len(s) <= n:
        return s
    lo = max(n // 2, n - 120)
    win = s[:n]
    for sep_group in (("。", "；", "！", "？", "\n"), ("，", "、", "：", ";", ",")):
        idx = max((win.rfind(ch, lo) for ch in sep_group), default=-1)
        if idx >= lo:
            cut = s[:idx + 1].strip()
            if sep_group[0] == "。":
                return cut
            return cut.rstrip("，、：;,") + "…"
    return s[:n - 1].rstrip() + "…"


_SPECIAL_HEADING_RE = re.compile(
    r"SDK|第三方|共享|对外提供|委托处理|权限|注销|撤回|推送|跨境|出境|未成年|儿童|存储|保存|投诉|联系",
    re.I,
)


def _select_policy_context(policy_text: str, pkg: Dict[str, Any], platform: str,
                           batch: List[Dict[str, Any]], budget: int = 14000) -> str:
    """按本批检测项与包内 SDK 从长政策中动态召回完整章节/自然段。

    短政策（<= budget）直接全文传入，零截断；长政策（如银行 2万~4.5万字隐私政策）
    不再无脑截前 6000 字，避免把位于后半篇的第三方 SDK 清单、跨境、存储、投诉等
    关键章节全部裁掉造成大量误判。
    """
    text = (policy_text or "").strip()
    if not text:
        return ""
    if len(text) <= budget:
        return text

    from privacy_compliance.policy import Policy, _split_sections, _norm

    paras = [x.strip() for x in text.splitlines() if x.strip()]
    sections, headings = _split_sections(paras, False, [])
    p = Policy(path="", name="", full_text=text, paragraphs=paras,
               sections=sections, headings=headings, n_chars=len(_norm(text)))

    # 收集本批检测项的检索词
    terms: List[str] = []

    def _add_term(t: str) -> None:
        t = (t or "").strip()
        if len(t) >= 2 and t not in terms:
            terms.append(t)

    rules_by_no: Dict[str, Any] = {}
    try:
        from privacy_compliance import engine as engine_mod
        rules_by_no = {r.no: r for r in engine_mod.load_rules(platform)}
    except Exception:
        rules_by_no = {}

    sdk_related = False
    for f in batch:
        no = str(f.get("no") or "")
        title = str(f.get("title") or "")
        req = str(f.get("requirement") or "")
        ev_text = " ".join(str(x) for x in (f.get("evidence") or [])[:6])
        if no.startswith(("5.1.3", "5.5.", "5.8.4")) or any(
            k in (title + req) for k in ("SDK", "sdk", "第三方", "共享", "对外提供", "委托")
        ):
            sdk_related = True
        r = rules_by_no.get(no)
        if r is not None:
            for t in getattr(r, "topic", []) or []:
                _add_term(str(t))
        blob = " ".join((title, req, ev_text))
        for tok in re.split(r"[、，,。；：:的及与和或向对在未不是否应说明告知明示/／\s（）()《》“”\"']+", blob):
            tok = tok.strip()
            if 2 <= len(tok) <= 12 and tok not in ("我们", "用户", "收集", "使用", "信息", "个人", "检测", "要求", "相关", "以及"):
                _add_term(tok)
        for tok in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,30}", blob):
            _add_term(tok)
        for kind, kws in judge_mod._INFO_TERMS.items():  # noqa: SLF001
            if kind in blob or any(k in blob for k in kws):
                _add_term(kind)
                for k in kws[:4]:
                    _add_term(k)

    if sdk_related:
        for k in ("第三方SDK", "第三方共享", "对外提供", "委托处理", "合作伙伴"):
            _add_term(k)
        try:
            for sdk in judge_mod._detect_sdks(judge_mod._facts(pkg), platform):  # noqa: SLF001
                _add_term(str(sdk.get("name") or "").split("（")[0].strip())
                vendor = str(sdk.get("vendor") or "").split("/")[0].strip()
                if vendor and vendor != "-":
                    _add_term(vendor)
        except Exception:
            pass

    norm_terms = [nt for nt in (_norm(t) for t in terms[:80]) if len(nt) >= 2]

    # 按章节评分挑选完整段落/章节，最终按原文顺序拼接
    outline = ("政策章节目录：" + "；".join(p.headings[:45])) if p.headings else ""
    used = len(outline) + 120
    selected_blocks: Dict[int, List[Tuple[int, str]]] = {}

    def _add_block(sec_idx: int, sub_idx: int, block: str) -> bool:
        nonlocal used
        block = (block or "").strip()
        if not block:
            return False
        existing = selected_blocks.setdefault(sec_idx, [])
        if any(b == block or block in b for _, b in existing):
            return False
        cost = len(block) + 2
        if used + cost > budget:
            return False
        existing.append((sub_idx, block))
        used += cost
        return True

    # 1) 保留开头（发布信息/总则）与结尾（更新/生效日期、联系方式）的完整自然段
    covered_paras = set()
    head_used = 0
    for idx, para in enumerate(p.paragraphs[:8]):
        if head_used == 0 and len(para) > 1000:
            clipped = _clip_sentence(para, 1000)
            if _add_block(-1, idx, clipped):
                head_used += len(clipped)
                covered_paras.add(para.strip())
            break
        if head_used + len(para) > 1000:
            break
        if _add_block(-1, idx, para):
            head_used += len(para)
            covered_paras.add(para.strip())
    tail_used = 0
    tail_start = max(0, len(p.paragraphs) - 3)
    for idx in range(len(p.paragraphs) - 1, tail_start - 1, -1):
        para = p.paragraphs[idx]
        if tail_used + len(para) > 800:
            if tail_used == 0:
                clipped = _clip_sentence(para, 800)
                if _add_block(100000, idx, clipped):
                    tail_used += len(clipped)
                    covered_paras.add(para.strip())
            break
        if _add_block(100000, idx, para):
            tail_used += len(para)
            covered_paras.add(para.strip())

    # 2) 为每个章节算相关度分数
    scored: List[Tuple[int, int, Any, List[str]]] = []
    for s_idx, sec in enumerate(p.sections):
        h = sec.heading or ""
        body = sec.text or ""
        norm_h = _norm(h)
        norm_b = _norm(body)
        score = 0
        if h and _SPECIAL_HEADING_RE.search(h):
            score += 3
        for nt in norm_terms:
            if nt in norm_h:
                score += 6
            elif nt in norm_b:
                score += 1
        if score > 0:
            sec_paras = [x.strip() for x in body.splitlines() if x.strip()]
            scored.append((score, s_idx, sec, sec_paras))

    scored.sort(key=lambda item: (-item[0], item[1]))

    # 3) 优先整章纳入（<= 2200 字），超长章节则仅纳入命中关键词的完整自然段
    for _, s_idx, sec, sec_paras in scored:
        if used >= budget - 100:
            break
        fresh_paras = [x for x in sec_paras if x not in covered_paras]
        if not fresh_paras:
            continue
        full_sec = ((sec.heading + "\n") if sec.heading else "") + sec.text.strip()
        if len(full_sec) <= 2200 and full_sec.strip() and len(fresh_paras) == len(sec_paras):
            if _add_block(s_idx, 0, full_sec):
                covered_paras.update(fresh_paras)
            continue
        matched_idxs = []
        for pi, para in enumerate(fresh_paras):
            np = _norm(para)
            hits = sum(1 for nt in norm_terms if nt in np)
            if hits > 0:
                matched_idxs.append((hits, pi, para))
        if not matched_idxs:
            continue
        # 标题先行，保证上下文完整
        if sec.heading:
            _add_block(s_idx, -1, sec.heading)
        matched_idxs.sort(key=lambda item: (-item[0], item[1]))
        chosen_pis = sorted(pi for _, pi, _ in matched_idxs[:8])
        for pi in chosen_pis:
            if _add_block(s_idx, pi, fresh_paras[pi]):
                covered_paras.add(fresh_paras[pi])

    ordered_parts: List[str] = []
    if outline:
        ordered_parts.append(outline)
    for s_idx in sorted(selected_blocks.keys()):
        for _, blk in sorted(selected_blocks[s_idx], key=lambda x: x[0]):
            if blk not in ordered_parts:
                ordered_parts.append(blk)

    excerpt = "\n".join(ordered_parts).strip()
    header = "（政策全文共 %d 字，以下为按本批检测项定位的完整章节与自然段摘录，共 %d 字）\n" % (
        len(text), len(excerpt))
    return header + excerpt


def _user_prompt(pkg: Dict[str, Any], platform: str,
                 batch: List[Dict[str, Any]], policy_brief: str = "",
                 policy_text: str = "", links_brief: str = "",
                 standard: str = "strict") -> str:
    head = ("以下是安装包的静态提取事实，请对 %d 个检测项逐一判定。\n\n"
            % len(batch))
    if str(standard or "").strip().lower() in ("lenient", "loose", "宽松", "宽"):
        head += (
            "【判定口径：宽松档】仅对证据明确缺失或政策与包内事实显著矛盾的情形倾向「不符合」；"
            "已作基本披露或需运行时复核的项优先判「符合」或「待核实」，不要苛求细节措辞。\n\n"
        )
    body_facts = _facts_block(pkg, platform)
    if policy_brief:
        head += ("【合规检测报告要求摘录】\n" + _clip(policy_brief, 1500) + "\n\n")
    if policy_text:
        selected_policy = _select_policy_context(policy_text, pkg, platform, batch)
        head += (
            "【隐私政策原文摘录】\n" + selected_policy + "\n\n"
            "这是被测对象的隐私政策正文。请把包内事实与政策表述交叉核对：政策声称"
            "不收集/不共享/未使用某类信息或某个第三方，而包内存在对应权限、敏感"
            "接口或 SDK 时，在 reason 里点名并把结论判为「待核实」，写清要抓什么包"
            "验证；不得仅凭包内事实直接判「不符合」。\n\n"
        )
    if links_brief:
        head += (
            links_brief + "\n\n"
            "以上是对隐私政策或包内入口链接的联网核验摘要。HTTP 401/403/429 及需 JS 渲染页不得误判为死链；"
            "若对端 SDK 政策提及采集高敏信息而主政策上下文未见披露，请在 reason 里点名并判「待核实」。\n\n"
        )
    body = "\n".join(_item_block(f) for f in batch)
    tail = (
        "\n\n只返回一个 JSON 对象，不要加解释、不要用 markdown 代码块：\n"
        '{"items":[{"no":"检测项编号","conclusion":"符合|不符合|待核实",'
        '"reason":"陈述句，20~100字","evidence":"引用的具体事实","advice":"整改或实测动作","confidence":0.7}]}\n'
        "items 必须覆盖全部 %d 项，编号不能改、不能漏。" % len(batch)
    )
    return head + "【包内事实】\n" + body_facts + "\n\n【待判定检测项】\n" + body + tail


def _cache_key(pkg: Dict[str, Any], platform: str, model: str, standard: str,
               policy_brief: str = "", policy_text: str = "",
               links_brief: str = "", base_url: str = "https://api.deepseek.com",
               facts_digest: str = "", target_digest: str = "") -> str:
    from privacy_compliance.providers import normalize_base_url
    standard = "lenient" if str(standard or "").strip().lower() in ("lenient", "loose", "宽松", "宽") else "strict"
    tag = hashlib.sha1(((policy_brief or "") + "\n@@\n" + (policy_text or "")
                        + "\n@@\n" + (links_brief or ""))
                       .encode("utf-8")).hexdigest()[:10]
    b_sig = hashlib.sha1(
        (normalize_base_url(base_url) or "https://api.deepseek.com").lower().encode("utf-8")
    ).hexdigest()[:6]
    f_sig = facts_digest or hashlib.sha1(_facts_block(pkg, platform).encode("utf-8")).hexdigest()[:8]
    t_sig = target_digest or "0"
    return "pkg|%s|%s|%s|%s|%s|%s|%s|%s" % (
        package_fingerprint(pkg), platform, b_sig, model, standard, tag, f_sig, t_sig)


_CACHE_MAX = 1000
_CACHE: "OrderedDict[str, Dict]" = OrderedDict()
_CACHE_LOCK = threading.Lock()
_TLS = threading.local()


def _cache_get(key: str) -> Optional[Dict]:
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None:
            _CACHE.move_to_end(key)
            return dict(hit)
        return None


def _cache_put(key: str, value: Dict) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = dict(value)
        _CACHE.move_to_end(key)
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)


def _cache_merge(key: str, updates: Dict) -> None:
    with _CACHE_LOCK:
        merged = dict(_CACHE.get(key) or {})
        merged.update(updates)
        _CACHE[key] = merged
        _CACHE.move_to_end(key)
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)


def _failed_store() -> List[str]:
    lst = getattr(_TLS, "failed", None)
    if lst is None:
        lst = []
        _TLS.failed = lst
    return lst


def last_failed_batches() -> List[str]:
    return list(_failed_store())


def last_usage_summary() -> Dict[str, Any]:
    u = getattr(_TLS, "usage", None)
    return dict(u) if isinstance(u, dict) else {}


def _judge_batch(client, pkg, platform, batch, policy_brief="",
                 policy_text="", links_brief="", standard="strict") -> Dict[str, Dict]:
    from privacy_compliance.ai import (AiError, _extract_json, _normalize_conclusion,
                                       _salvage_items)
    msgs = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": _user_prompt(pkg, platform, batch, policy_brief,
                                                 policy_text, links_brief, standard=standard)},
    ]
    raw = client.chat(msgs, max_tokens=8192)
    items = None
    try:
        data = _extract_json(raw)
        got_items = data.get("items")
        if isinstance(got_items, list):
            items = got_items
    except AiError:
        items = None
    if items is None:
        items = _salvage_items(raw)
        if not items:
            raise AiError("模型输出缺少可解析的 items 数组：%s" % str(raw)[:300])

    wanted = {f["no"] for f in batch}
    out: Dict[str, Dict] = {}
    for it in items:
        if not isinstance(it, dict):
            continue
        no = str(it.get("no") or "").strip()
        if no not in wanted:
            continue
        concl = _normalize_conclusion(it.get("conclusion"))
        try:
            conf = float(it.get("confidence"))
            if not math.isfinite(conf):
                conf = 0.0
        except Exception:
            conf = 0.0
        out[no] = {
            "conclusion": concl,
            "reason": _clip_sentence(str(it.get("reason") or ""), 320),
            "evidence": _clip_sentence(str(it.get("evidence") or ""), 320),
            "advice": _clip_sentence(str(it.get("advice") or ""), 360),
            "confidence": max(0.0, min(1.0, conf)),
            "by": "ai",
        }
    # 漏答不整批报废：模型通常只漏一两项，把已答的丢掉等于白花钱，
    # 而且剩下那些项明明有结论却被降级，报告质量反而更差。
    # 漏的那几项单独记账，由调用方标 aiNote。
    missing = sorted(wanted - set(out))
    return out, missing


def adjudicate(pkg: Dict[str, Any], platform: str,
               findings: List[Dict[str, Any]],
               rules_by_no: Dict[str, Any],
               api_key: str,
               base_url: str = "https://api.deepseek.com",
               model: str = "",
               standard: str = "strict",
               policy_brief: str = "",
               policy_text: str = "",
               links_brief: str = "",
               batch_size: int = BATCH_SIZE,
               max_workers: int = MAX_WORKERS,
               max_findings: Optional[int] = None,
               progress: Optional[Callable[[int, int, str], None]] = None,
               cancel_event: Optional[threading.Event] = None) -> List[Dict[str, Any]]:
    """对 findigs（judge 的产出）逐项做 AI 研判，把建议写回每条。

    每个 finding 会被补上：
      ai: {conclusion, reason, evidence, advice, confidence, by}
    以及顶层 aiConclusion / aiReason，方便前端直接取用。
    AI 失败时保留原样并打 aiNote，绝不静默假装成功。
    """
    t0 = time.monotonic()
    _failed_store().clear()
    _TLS.usage = {}

    # 模型名留空 → 按 baseUrl 退回该服务商的快速档。必须在算缓存键之前定下来，
    # 否则空串进键，换个默认模型后又吃到旧结论。
    from privacy_compliance.ai import AiCancelledError, is_reasoning_model, resolve_model
    from privacy_compliance.providers import is_keyless_base_url
    model = resolve_model(base_url, model)

    pkg = _as_dict(pkg)
    rules_by_no = _as_dict(rules_by_no)
    findings = [f for f in _as_list(findings) if isinstance(f, dict) and isinstance(f.get("no"), str) and f.get("no")]
    standard = "lenient" if str(standard or "").strip().lower() in ("lenient", "loose", "宽松", "宽") else "strict"
    if not findings:
        return findings
    if not (api_key or "").strip() and not is_keyless_base_url(base_url):
        for f in findings:
            for k in ("ai", "aiConclusion", "aiReason"):
                f.pop(k, None)
            f["aiNote"] = "未提供 API Key，仅输出静态证据"
        return findings

    batch_size = max(1, int(batch_size or BATCH_SIZE))
    order = {"倾向不符合": 3, "需实测": 2, "倾向符合": 1}
    ranked = sorted(
        findings,
        key=lambda f: (-order.get(f.get("suggested") or "", 0),
                       -{"high": 3, "medium": 2, "low": 1}.get(f.get("confidence") or "", 0),
                       f.get("no") or ""),
    )
    target = ranked[:max(1, int(MAX_FINDINGS if max_findings is None else max_findings))]
    target_ids = {id(f) for f in target}
    skipped = {f["no"] for f in findings if id(f) not in target_ids}

    enriched: List[Dict[str, Any]] = []
    for f in target:
        r = rules_by_no.get(f["no"])
        g = dict(f)
        if r is not None:
            g["requirement"] = getattr(r, "requirement", "") or ""
            g["standard"] = getattr(r, "standard", "") or ""
            g["title"] = g.get("title") or getattr(r, "title", "")
        enriched.append(g)

    if not policy_brief:
        policy_brief = default_report_standard(platform)

    target_digest = hashlib.sha1(
        json.dumps(
            [(f.get("no"), f.get("suggested"), f.get("confidence"), (f.get("evidence") or [])[:4])
             for f in enriched],
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()[:8]
    facts_digest = hashlib.sha1(_facts_block(pkg, platform).encode("utf-8")).hexdigest()[:8]
    key = _cache_key(
        pkg, platform, model, standard, policy_brief, policy_text, links_brief,
        base_url=base_url, facts_digest=facts_digest, target_digest=target_digest,
    )
    cached = _cache_get(key) or {}

    uncached = [f for f in enriched if f["no"] not in cached]
    batches: List[List[Dict[str, Any]]] = [
        uncached[i:i + batch_size] for i in range(0, len(uncached), batch_size)
    ]

    effective_workers = min(max_workers, 4) if is_reasoning_model(model) else max_workers
    client = (_client(api_key, base_url, model, cancel_event=cancel_event)
              if cancel_event is not None else _client(api_key, base_url, model))
    results: Dict[str, Dict] = {}
    total_steps = len(batches) + (1 if cached and not batches else 0)
    done = 0
    def _call_progress(d, t, m):
        if not progress:
            return
        try:
            progress(d, t, m)
        except AiCancelledError:
            raise
        except Exception:
            pass

    _call_progress(0, max(1, total_steps), "已命中缓存" if cached and not batches else "准备包侧 AI 研判…")

    def work(chunk):
        if cancel_event is not None and cancel_event.is_set():
            raise AiCancelledError("已取消 AI 研判")
        return _judge_batch(client, pkg, platform, chunk, policy_brief,
                            policy_text, links_brief, standard=standard)

    failed: List[str] = []
    by_no = {f["no"]: f for f in enriched}
    _OUTPUT_SIDE = ("解析 JSON", "空内容", "items 数组", "漏答", "可解析的 items")

    def _run(chunks: List[List[Dict[str, Any]]], *, record_missing: bool = False) -> List[str]:
        nonlocal done
        retry: List[str] = []
        if not chunks:
            return retry
        pool = ThreadPoolExecutor(max_workers=max(1, min(effective_workers, len(chunks))))
        cancelled = False
        try:
            fut_map = {pool.submit(work, b): b for b in chunks}
            pending_futs = set(fut_map.keys())
            while pending_futs:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    for f in pending_futs:
                        f.cancel()
                    raise AiCancelledError("已取消 AI 研判")
                finished, pending_futs = futures_wait(
                    pending_futs, timeout=0.15, return_when=FIRST_COMPLETED
                )
                for fut in finished:
                    chunk = fut_map[fut]
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise AiCancelledError("已取消 AI 研判")
                    try:
                        got, missing = fut.result()
                    except AiCancelledError:
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise
                    except Exception as exc:  # noqa: BLE001
                        msg = str(exc)[:160]
                        failed.append("批次 %s：%s"
                                      % (",".join(f["no"] for f in chunk), msg))
                        if any(k in msg for k in _OUTPUT_SIDE):
                            retry.extend(f["no"] for f in chunk)
                        done += 1
                        _call_progress(done, max(1, total_steps), "第 %d 批失败，已降级" % done)
                        continue
                    results.update(got)
                    done += 1
                    if missing:
                        if record_missing:
                            failed.append("模型漏答：%s" % "、".join(missing))
                        retry.extend(missing)
                        _call_progress(done, max(1, total_steps), "已完成 %d/%d 批，%d 项待补漏" % (done, total_steps, len(missing)))
                    else:
                        _call_progress(done, max(1, total_steps), "已完成 %d/%d 批" % (done, total_steps))
        finally:
            pool.shutdown(wait=not cancelled, cancel_futures=cancelled)
        return retry

    still_missing_set = set()
    try:
        retry_nos = _run(batches, record_missing=False)
        if retry_nos:
            small = max(1, batch_size // 4)
            pending_nos = [no for no in dict.fromkeys(retry_nos) if no not in results]
            if pending_nos:
                retry_chunks = [[by_no[no] for no in pending_nos[i:i + small]]
                                for i in range(0, len(pending_nos), small)]
                total_steps += len(retry_chunks)
                _call_progress(done, max(1, total_steps), "补漏重试 %d 项…" % len(pending_nos))
                _run(retry_chunks, record_missing=False)
            still_missing = [no for no in dict.fromkeys(retry_nos) if no not in results]
            still_missing_set = set(still_missing)
            if still_missing:
                failed.append("补漏后仍未取得结论：%s" % "、".join(still_missing))
    finally:
        if hasattr(client, "usage_summary"):
            u = client.usage_summary()
            u["elapsedMs"] = int((time.monotonic() - t0) * 1000)
            _TLS.usage = u

    _failed_store().extend(failed)
    allres = dict(cached)
    allres.update(results)
    if results:
        _cache_merge(key, results)

    for f in findings:
        no = f.get("no")
        hit = allres.get(no)
        if hit:
            f.pop("aiNote", None)
            f["ai"] = hit
            f["aiConclusion"] = hit["conclusion"]
            f["aiReason"] = hit["reason"]
        else:
            for k in ("ai", "aiConclusion", "aiReason"):
                f.pop(k, None)
            if no in skipped:
                f["aiNote"] = "证据较弱，未送 AI 研判（可用 /artifact/ai 单独研判）"
            elif no in still_missing_set:
                f["aiNote"] = "模型未作答该项，已保留静态证据"
            else:
                f["aiNote"] = "AI 研判失败，已保留静态证据"
    return findings


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    n_ai = sum(1 for f in findings if f.get("ai"))
    by = {}
    for f in findings:
        c = (f.get("ai") or {}).get("conclusion")
        if c:
            by[c] = by.get(c, 0) + 1
    failed = last_failed_batches()
    usage = last_usage_summary()
    out = {
        "total": len(findings),
        "aiJudged": n_ai,
        "aiNotJudged": len(findings) - n_ai,
        "byAiConclusion": by,
        "failedBatches": failed,
        "note": "AI 结论为建议，须由检测人确认后写入报告",
    }
    if usage and usage.get("requests"):
        out["usage"] = usage
    # 全部失败时必须给 reason。否则前端只能拿到 used=false 和一堆批次报错，
    # 界面上写「AI 未生效（未知原因）」——把 401/超时这种本可以自助解决的
    # 信息，变成了一句让人不知所措的「未知」。部分失败不给 reason：
    # 那时结论是有的，再顶一条红字会让人以为整轮都没跑成。
    if n_ai == 0 and findings:
        if failed:
            out["reason"] = "AI 研判全部失败（%s）。已降级为静态证据。" % failed[0][:180]
        else:
            out["reason"] = "AI 未返回任何结论，已降级为静态证据"
    return out


__all__ = ["adjudicate", "summarize", "package_fingerprint", "SYSTEM_PROMPT",
           "last_failed_batches", "default_report_standard"]
