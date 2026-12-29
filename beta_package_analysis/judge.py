"""包内静态事实 → 检测项证据映射。

**这一层不做结论。** 它只回答一件事：这个安装包里有哪些东西，会让哪几条
检测项有「值得核实的证据」。理由写在下面，因为它决定了整个模块的边界。

静态解析能拿到什么、拿不到什么
--------------------------------
能拿到（确定性）：Manifest 声明的权限、导出的组件、debuggable/allowBackup、
cleartext 配置、打包进去的第三方 SDK、dex 里出现的包名前缀、
IPA 的 NS*UsageDescription 用途说明、小程序 app-config 的 requiredPrivateInfos。

拿不到（必须抓包/实测）：权限**实际有没有被调用**、调用发生在同意前还是同意后、
采集频次、后台/静默行为、个人信息是否真的上传、上传到哪。
5.2.1.7、5.3.2.2、5.3.3.1 这类规则的核心事实全在「运行时」，静态侧无从判断。

所以本模块输出的是 `conclusion=PENDING` 的**待办清单**：每条给出
`kind`（证据种类）、`evidence`（原始事实）、`ask`（该去核实什么）、
`suggested`（静态证据指向的方向）。把它当结论用会直接产出冤案 ——
「声明了 READ_CONTACTS」不等于「偷了通讯录」。

唯一能给出方向性判断的是**政策文本与包内事实的交叉核对**：包里检测到某个
SDK，政策里完全没提这个名字，那 5.1.3.3（未告知所集成第三方SDK）就基本成立。
这需要调用方把政策原文传进来，没传就只出事实、不给方向。
"""
from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

_DATA = Path(__file__).resolve().parent.parent / "data" / "artifact"

# ---------------------------------------------------------------------------
# 证据种类 → 该种类事实天然落在哪些规则上
# ---------------------------------------------------------------------------

# 第三方 SDK 只要有采集行为，这几条披露/告知义务就都成立（与具体 SDK 无关）。
# 依据：《App违法违规收集使用个人信息行为认定方法》第一条、GB/T 35273 5.4。
SDK_DISCLOSURE_RULES = [
    "5.1.3.3",   # 未告知所集成第三方SDK收集使用个人信息规则
    "5.5.1.1",   # 未明示分享的第三方SDK收集个人信息行为
    "5.5.2.1",   # 未满足最小必要第三方SDK要求
    "5.5.2.3",   # 未明示SDK申请权限和收集行为要求
    "5.8.4.3",   # 未展示App和第三方SDK收集个人信息基本情况
    "5.8.4.4",   # 第三方SDK信息披露合规
]

# SDK 分类 → 额外触发的规则
SDK_CATEGORY_RULES: Dict[str, List[str]] = {
    "热更新": ["5.5.2.4"],            # 未明示第三方SDK热更新要求
    "广告营销": ["5.2.4.1", "5.2.4.3", "5.8.7.1"],  # 定向推送 / 关闭选项 / 可变更标识码
    "推送通知": ["5.2.4.3"],
    "风控安全": ["5.7.3.1"],          # 设备指纹落在设备信息专项
    "应用加固": ["5.8.4.4"],
    "统计分析": ["5.2.1.4", "5.2.1.6"],
    "即时通讯": ["5.7.9.1"],
    "音视频": ["5.7.9.1"],
    "直播": ["5.7.9.1"],
}

# SDK collects 里的信息类型短语 → 对应的专项规则。
# 用短语而非泛词：`采集`/`信息`/`数据` 这类词会把什么都命中（宽松档踩过这个坑）。
# 这里的短语全部取自 sdk_fingerprints.json 的实际取值，是受控词表，不是自然语言。
COLLECT_RULES: List[tuple] = [
    ("设备信息", ["5.2.1.4", "5.2.1.6", "5.7.3.1"]),
    ("设备指纹", ["5.7.3.1"]),
    ("应用安装列表", ["5.2.1.4", "5.7.2.1"]),
    ("位置信息", ["5.7.7.1"]),
    ("摄像头", ["5.7.9.1"]),
    ("麦克风", ["5.7.9.1"]),
    ("剪贴板", ["5.5.1.8"]),
    ("通讯录", ["5.7.6.1"]),
    ("联系人", ["5.7.6.1"]),
    ("短信", ["5.7.4.1"]),
    ("通话记录", ["5.7.5.1"]),
    ("传感器", ["5.7.10.1"]),
    ("相册", ["5.7.11.1"]),
    ("照片", ["5.7.11.1"]),
    ("日历", ["5.7.1.1"]),
    ("人脸", ["5.7.8.1"]),
    ("活体", ["5.7.8.1"]),
    ("生物识别", ["5.7.8.1"]),
    ("指纹", ["5.7.8.1"]),
    ("SIM", ["5.7.3.1"]),
    ("加速度", ["5.7.10.1"]),
    ("陀螺仪", ["5.7.10.1"]),
    ("浏览与交易行为", ["5.7.13.1"]),
    ("交易", ["5.7.13.1"]),
]

_NON_BIOMETRIC_FP_RE = re.compile(r"(?:设备|硬件|浏览器|音频|声纹|canvas)\s*指纹", re.I)

# Manifest 里的危险信号 → 规则 + 说明
MANIFEST_SIGNALS: List[tuple] = [
    ("debuggable", ["5.8.6.1"],
     "应用以 debuggable 状态发布，任意调试器可 attach 读取进程内存与本地数据"),
    ("allowBackup", ["5.8.6.1"],
     "android:allowBackup 未关闭，本地数据可被 adb backup 导出"),
    ("cleartext", ["5.8.6.1"],
     "允许明文 HTTP 传输，个人信息存在被中间人截获的风险"),
    ("exported", ["5.8.6.1"],
     "存在未加权限保护的导出组件，同设备其他应用可直接调起并传入数据"),
]

# iOS：这条用途说明本身就是「申请权限时同步告知目的」的证据（系统强制弹窗展示该文案）
IOS_USAGE_RULES = ["5.1.3.6", "5.2.2.1"]

# 用途说明敷衍的判定：长度不足，或通篇套话
# 「敷衍」的判据只有两类：① 短到根本装不下「目的＋对象」；② 纯套话。
#
# 曾经这里还有一条 `^(用于|为了|…).{0,6}$`，本意是抓「用于某某」这种半句话，
# 但它把「用于展示附近网点」（8 字，目的与对象都写清楚了）也判成敷衍，
# 直接给出「倾向不符合」——**这是最不能接受的一种错**：把人写对了的说明说成
# 违规，使用者照着改反而改坏。所以删掉长度锚定那一段，长度交给 _MIN_USAGE_LEN。
_VAGUE_USAGE = re.compile(
    r"改善服务|提升体验|优化体验|更好(地)?服务|提升服务质量|"
    r"提供更好的|必要权限$|^.{0,4}$"
)
# 8 字：低于这个长度连「做什么」都写不完（例：「用于定位」5 字已属敷衍）。
_MIN_USAGE_LEN = 8


def _load_json(name: str) -> Dict[str, Any]:
    p = _DATA / name
    try:
        with p.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


_cache: Dict[str, Any] = {}


def _sdk_index() -> List[tuple]:
    """(key, sdk, kind) 的扁平索引。kind 决定匹配规则，避免 `com.mob` 命中 `com.mobilebank`。

    kind='pkg'     包名/类名 —— 必须按点分段边界匹配
    kind='asset'   资产文件名 —— 按路径末段匹配
    kind='so'      原生库文件名 —— 按文件名匹配
    kind='fw'      iOS framework 名 —— IPA 里第三方 SDK 以 framework 出现，
                   包名匹配不到（Mach-O 里没有 Java 包名），只能靠框架名
    """
    if "sdk" not in _cache:
        rows: List[tuple] = []
        sdks_list = _load_json("sdk_fingerprints.json").get("sdks") or []
        sdks_by_id: Dict[str, Dict[str, Any]] = {}
        max_k_segs = 1
        for sdk in sdks_list:
            sid = sdk.get("id")
            if isinstance(sid, str) and sid:
                sdks_by_id[sid] = sdk
            for pkg in sdk.get("packages") or []:
                pl = pkg.lower()
                rows.append((pl, sdk, "pkg"))
                max_k_segs = max(max_k_segs, pl.replace("/", ".").count(".") + 1)
            for cls in sdk.get("classes") or []:
                cl = cls.lower()
                rows.append((cl, sdk, "pkg"))
                max_k_segs = max(max_k_segs, cl.replace("/", ".").count(".") + 1)
            for a in sdk.get("assets") or []:
                rows.append((a.lower(), sdk, "asset"))
            for so in sdk.get("so") or []:
                rows.append((so.lower(), sdk, "so"))
            for fw in sdk.get("frameworks") or []:
                rows.append((fw.lower(), sdk, "fw"))
            for ic in sdk.get("iosClasses") or []:
                rows.append((ic.lower(), sdk, "objc"))
            for bd in sdk.get("bundles") or []:
                rows.append((bd.lower(), sdk, "bundle"))
            for op in sdk.get("ohpmPackages") or []:
                rows.append((op.lower(), sdk, "ohpm"))
        _cache["sdk"] = rows
        _cache["sdk_by_id"] = sdks_by_id
        _cache["sdk_max_pkg_segs"] = max_k_segs
    return _cache["sdk"]


def _perm_map() -> Dict[str, Dict[str, Any]]:
    if "perm" not in _cache:
        out: Dict[str, Dict[str, Any]] = {}
        for p in _load_json("permission_map.json").get("permissions") or []:
            key = (p.get("permission") or "").lower()
            if key:
                out[key] = p
        _cache["perm"] = out
    return _cache["perm"]


def _known_rules(platform: str) -> Optional[Dict[str, str]]:
    """该平台口径下真实存在的规则号 → 标题。规则号对不上就丢掉，避免串档。

    取不到规则库时返回 None，此时**不做过滤**：宁可多列证据让人自己核对，
    也不能因为一个 import 失败就把整份清单悄悄清空（那会让解析结果看起来
    「什么都没发现」，比报错更危险）。
    """
    key = "rules:" + platform
    if key in _cache:
        return _cache[key]
    out: Optional[Dict[str, str]]
    try:
        # beta_package_analysis 与 privacy_compliance 是同级顶层包，项目根在 sys.path
        from privacy_compliance import engine
        out = {r.no: r.title for r in engine.load_rules(platform)}
    except Exception as exc:  # noqa: BLE001 - 记录原因，不静默
        _warn("load_rules(%r) failed: %s: %s" % (platform, type(exc).__name__, exc))
        out = None
    _cache[key] = out
    return out


def _warn(msg: str) -> None:
    import sys
    sys.stderr.write("[beta.judge] %s\n" % msg)


# ---------------------------------------------------------------------------
# 证据收集
# ---------------------------------------------------------------------------

def _ev(kind: str, no: str, text: str, ask: str,
        suggested: str = "需实测", confidence: str = "medium",
        source: str = "") -> Dict[str, Any]:
    return {
        "no": no, "kind": kind, "evidence": text, "ask": ask,
        "suggested": suggested, "confidence": confidence, "source": source,
    }


def _hits(perm: str, meta: Dict[str, Any]) -> List[tuple]:
    """一条权限命中的 (信息类型, 规则号) 明细，给证据里写人话用。"""
    return [(perm, r) for r in (meta.get("ruleNos") or [])]


def _as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _as_list(v: Any) -> List[Any]:
    return v if isinstance(v, list) else []


def _facts(pkg: Dict[str, Any]) -> Dict[str, Any]:
    """把 APK 的 `manifest` 子字典摊到顶层，让 iOS/Android/小程序三种载荷同构。

    APK 的解析结果把 Manifest 字段收在 `manifest` 里（保持与 axml.to_dict()
    的键名一致），IPA 是平铺的。判定层只关心「有没有这个事实」，不该为两种
    形状写两套取值，所以在这里统一。
    """
    if not isinstance(pkg, dict):
        return {}
    m = pkg.get("manifest")
    if not isinstance(m, dict):
        return pkg
    merged = dict(pkg)
    for k, v in m.items():
        merged.setdefault(k, v)
    return merged


def _perm_without_api_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """声明了权限，但 dex 里找不到任何相关 API 引用 → 疑似「申请了用不到的权限」。

    这是 5.4.1.2 / 5.3.4.1 的静态线索，也是**唯一**能静态触及这两条的路径。
    但必须把话说清楚：搜不到不等于没调用 —— 混淆改名、通过反射调用、
    走第三方 SDK（其 dex 可能是加固的）都会让 marker 消失。所以：
      * 置信度一律 low，方向一律「需实测」，绝不倾向不符合；
      * 只在权限确实声明了、且该权限涉及的规则号下**一个 marker 都没命中**时提，
        避免一份报告里堆几十条这种弱信号。

    映射关系不另建表：权限的 ruleNos 与 marker 的 rules 有交集即视为「有调用证据」，
    这样规则库改动后两边自动同步，不会出现两套表互相漂移。
    """
    pkg = _facts(pkg)
    if _as_dict(pkg.get("packer")).get("packed"):
        return []
    try:
        from .features import detect_packer_and_frameworks
        if detect_packer_and_frameworks(pkg, "android").get("packed"):
            return []
    except Exception:
        pass
    refs = [r for r in _as_list(_as_dict(pkg.get("apiRefs")).get("hits")) if isinstance(r, dict)]
    if not refs:
        return []          # 一个 marker 都没扫到，多半是加固/混淆，不做推断
    covered_rules = set()
    for r in refs:
        covered_rules.update(x for x in _as_list(r.get("rules")) if isinstance(x, str))

    pm = _perm_map()
    suspects: List[str] = []
    for perm in _as_list(pkg.get("permissions")):
        if not isinstance(perm, str) or not perm:
            continue
        meta = pm.get(perm.lower()) or {}
        rules = set(meta.get("ruleNos") or [])
        if not rules:
            continue
        if rules & covered_rules:
            continue
        suspects.append("%s（%s）" % (perm.rsplit(".", 1)[-1],
                                      meta.get("label") or "?"))
    if not suspects:
        return []
    return [_ev(
        "permission-unused", "5.4.1.2",
        "声明了 %d 项权限，但在 dex 中未找到对应 API 引用：%s"
        % (len(suspects), "、".join(suspects[:8]) + ("等" if len(suspects) > 8 else "")),
        "在真机上逐个功能走查，确认这些权限对应的能力是否真被使用；"
        "若确实用不到，则属「申请当前未使用到的权限」",
        "需实测", "low", source="permission-unused")]


def _api_ref_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """dex 里的敏感 API 引用痕迹 → 证据。

    与权限声明的区别要讲清楚，否则使用者会把两者混为一谈：
    权限声明说明「App 有权拿」，API 引用说明「代码里确实有调用点」。
    后者强得多——很多 App 申请一堆权限却从不调用，也有绕开权限走系统服务的。
    但它仍不证明执行路径可达、不证明运行时被触发、不证明数据被上传，
    所以一律「需实测」，绝不因命中而改判。
    """
    refs = [r for r in _as_list(_as_dict(pkg.get("apiRefs")).get("hits")) if isinstance(r, dict)]
    out: List[Dict[str, Any]] = []
    for ref in refs:
        label = ref.get("label") or ref.get("marker")
        info = ref.get("info") or "个人信息"
        count = ref.get("count") or 1
        for r in _as_list(ref.get("rules")):
            if not isinstance(r, str) or not r:
                continue
            out.append(_ev(
                "api", r,
                "dex 中引用了 %s（%s），涉及：%s，共出现 %d 次"
                % (ref.get("marker"), label, info, count),
                "抓包/动态调试确认该 API 是否被实际调用、在任何同意动作之前是否已调用",
                ref.get("suggested") or "需实测", "medium",
                source="api:%s" % ref.get("marker"),
            ))
    if refs:
        # 汇总一条，避免同一份报告里几十条孤立证据看不出规模
        out.append(_ev(
            "api", "5.2.1.4",
            "dex 中共命中 %d 类敏感 API 引用（%s）"
            % (len(refs), "、".join(str(r.get("label")) for r in refs[:6])
               + ("等" if len(refs) > 6 else "")),
            "统计全部敏感 API 的调用时机分布，确认是否超出实现业务功能所必需",
            "需实测", "medium", source="api:summary",
        ))
    return out


def _policy_entry_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """包内是否存在隐私政策入口 → 5.1.1.1 的证据。

    有入口 ≠ 合规：入口可能点不开、可能指向空白页、可能只是首次弹窗里的
    一行字。没有入口则强得多——连入口字符串都没有，很难说用户能查阅到。
    所以「有」只给需实测，「没有」也给需实测但置信度更高并写明理由，
    绝不直接判不符合（有的 App 把政策文本整段写进代码，不含「隐私政策」字样）。
    """
    pe = _as_dict(pkg.get("policyEntry"))
    if not pe or pe.get("error"):
        return []
    out: List[Dict[str, Any]] = []
    urls = [str(u) for u in _as_list(pe.get("urls")) if isinstance(u, str) and u]
    if pe.get("hasEntry"):
        detail = []
        phrases = _as_dict(pe.get("phrases"))
        if phrases:
            detail.append("含字样 %s" % "、".join(
                "%s×%d" % (k, v if isinstance(v, (int, float)) else 1)
                for k, v in list(phrases.items())[:4]))
        if urls:
            detail.append("含链接 %s" % "、".join(urls[:3]))
        out.append(_ev(
            "policy", "5.1.1.3",
            "包内存在隐私政策入口痕迹：%s" % "；".join(detail),
            "在真机上找到该入口并点开，确认可正常访问、内容完整、非空白页",
            "需实测", "medium", source="policyEntry"))
        if pe.get("plaintextEntry"):
            out.append(_ev(
                "policy", "5.8.6.1",
                "包内隐私政策入口只有明文 http 链接：%s" % "、".join(
                    str(u) for u in _as_list(pe.get("httpUrls"))[:5]),
                "抓包确认该页面是否真以明文 HTTP 加载，以及是否会被劫持替换",
                "倾向不符合", "high", source="policyEntry.plaintext"))
    else:
        is_packed = bool(_as_dict(pkg.get("packer")).get("packed"))
        if is_packed:
            out.append(_ev(
                "policy", "5.1.1.1",
                "包内明文区未检出任何隐私政策入口痕迹（已扫描 %d 个文本类条目；"
                "注：该安装包已加壳保护，隐私政策入口字符串或链接可能位于加密 DEX 壳内，需真机运行核实）"
                % len(_as_list(pe.get("scanned"))),
                "在真机上启动应用查找首次隐私弹窗与设置页隐私政策入口；加壳包无法仅凭静态未检出判定无隐私政策",
                "需实测", "low", source="policyEntry.absent"))
        else:
            out.append(_ev(
                "policy", "5.1.1.1",
                "包内未检出任何隐私政策入口痕迹（已扫描 %d 个文本类条目，"
                "未命中「隐私政策」等字样，也未命中含 privacy 的链接）"
                % len(_as_list(pe.get("scanned"))),
                "在真机上逐个页面查找隐私政策入口；若确实没有，则该条成立",
                "需实测", "medium", source="policyEntry.absent"))
    return out


def _android_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    pkg = _facts(pkg)
    out: List[Dict[str, Any]] = []
    perms: List[str] = [p for p in _as_list(pkg.get("permissions")) if isinstance(p, str) and p]
    pm = _perm_map()

    for perm in perms:
        meta = pm.get(perm.lower()) or {}
        label = meta.get("label") or perm.rsplit(".", 1)[-1]
        info = "、".join(meta.get("infoTypes") or []) or "个人信息"
        rules = meta.get("ruleNos") or []
        if not rules:
            continue
        for r in rules:
            out.append(_ev(
                "permission", r,
                "AndroidManifest 声明了 %s（%s），涉及：%s" % (perm, label, info),
                "抓包确认该权限对应的接口是否被实际调用、调用时机是否在用户同意之后",
                "需实测", "high", source=perm,
            ))

    # 特殊权限单独放大：这些一旦申请，动手能力远超「读取」级别
    special = [p for p in perms
               if p.rsplit(".", 1)[-1] in
               ("SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
                "BIND_NOTIFICATION_LISTENER_SERVICE", "REQUEST_INSTALL_PACKAGES",
                "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS", "PACKAGE_USAGE_STATS")]
    if special:
        out.append(_ev(
            "permission", "5.4.1.1",
            "申请了高控制力特殊权限：%s" % "、".join(sorted(special)),
            "确认这些权限与现有业务功能的对应关系，以及是否在无该功能需求时也申请",
            "需实测", "high", source="special-permissions",
        ))
    if "android.permission.ACCESS_BACKGROUND_LOCATION" in perms:
        out.append(_ev(
            "permission", "5.3.3.2",
            "声明了 ACCESS_BACKGROUND_LOCATION，具备后台持续定位能力",
            "在后台运行状态下抓包，确认是否存在静默定位采集及其频次",
            "需实测", "high", source="ACCESS_BACKGROUND_LOCATION",
        ))
    if "android.permission.QUERY_ALL_PACKAGES" in perms:
        out.append(_ev(
            "permission", "5.7.2.1",
            "声明了 QUERY_ALL_PACKAGES，可读取设备已安装应用清单",
            "确认是否读取完整应用列表、是否用于非必要的目的（如风控以外的画像）",
            "需实测", "high", source="QUERY_ALL_PACKAGES",
        ))

    # Manifest 危险配置
    if pkg.get("debuggable"):
        out.append(_ev("manifest", "5.8.6.1",
                       "android:debuggable=\"true\"", "确认是否为对外发布版本",
                       "倾向不符合", "high", source="manifest.debuggable"))
    if pkg.get("allowBackup"):
        out.append(_ev("manifest", "5.8.6.1",
                       "android:allowBackup=\"true\"（未显式关闭）",
                       "尝试 adb backup 导出应用数据，确认敏感数据是否随之落地",
                       "倾向不符合", "high", source="manifest.allowBackup"))
    if pkg.get("usesCleartextTraffic"):
        out.append(_ev("manifest", "5.8.6.1",
                       "android:usesCleartextTraffic=\"true\"",
                       "抓包确认个人信息上传链路是否走明文 HTTP",
                       "倾向不符合", "high", source="manifest.usesCleartextTraffic"))
    nsc_detail = _as_dict(pkg.get("networkSecurityDetail"))
    if nsc_detail:
        nsc_entry = str(nsc_detail.get("entry") or pkg.get("networkSecurityConfig") or "res/xml")
        if nsc_detail.get("baseCleartext"):
            out.append(_ev(
                "manifest", "5.8.6.1",
                "network_security_config（%s）全局开启了 base-config cleartextTrafficPermitted=\"true\"，允许明文 HTTP 传输"
                % nsc_entry,
                "抓包确认个人信息与登录/交易链路是否走明文 HTTP，生产包应关闭全局明文传输",
                "倾向不符合", "high", source="manifest.networkSecurityConfig.cleartext",
            ))
        if nsc_detail.get("cleartextDomains"):
            nsc_doms = [str(d) for d in _as_list(nsc_detail.get("cleartextDomains")) if d]
            if nsc_doms:
                out.append(_ev(
                    "manifest", "5.8.6.1",
                    "network_security_config（%s）为 %d 个域名开启了明文 HTTP 例外：%s"
                    % (nsc_entry, len(nsc_doms), "、".join(nsc_doms[:6])),
                    "核实上述明文例外域名是否用于传输个人信息或生产接口",
                    "需实测", "high", source="manifest.networkSecurityConfig.domains",
                ))
        if nsc_detail.get("trustUserCerts"):
            out.append(_ev(
                "manifest", "5.8.6.1",
                "network_security_config（%s）在生产配置中信任用户安装证书（certificates src=\"user\"），存在中间人抓包解密风险"
                % nsc_entry,
                "确认是否为测试/UAT 配置误带入发布包，正式环境不应在 base/domain-config 信任 user 证书",
                "倾向不符合", "high", source="manifest.networkSecurityConfig.userCerts",
            ))
    elif pkg.get("networkSecurityConfig"):
        out.append(_ev("manifest", "5.8.6.1",
                       "配置了 networkSecurityConfig（%s），需查看是否存在明文例外域"
                       % pkg["networkSecurityConfig"],
                       "检查该 xml 里的 cleartextTrafficPermitted 例外域名",
                       "需实测", "medium", source="manifest.networkSecurityConfig"))

    exported = [c for c in _as_list(pkg.get("components"))
                if isinstance(c, dict) and c.get("exported") and not c.get("permission")]
    if exported:
        names = "、".join(str(c.get("name") or "?") for c in exported[:6])
        # 归入 5.8.6.1（传输和存储未采用加密等安全措施）而不是某个更细的条目：
        # 规则库里没有专门的「组件访问控制」项，而本条的「等安全措施」是唯一
        # 能容纳它的口袋条款。为了报告读起来不别扭，证据写成「可由任意应用调起」
        # 这种直接指向数据可被他人读取的形态，而不是干巴巴报组件名。
        out.append(_ev("manifest", "5.8.6.1",
                       "导出且未加权限保护的组件 %d 个（%s），同设备任意应用均可调起"
                       % (len(exported), names),
                       "确认同设备其他应用能否通过这些组件读取或写入个人信息",
                       "需实测", "high", source="manifest.exported"))

    # Android 11+ <queries> 软件包可见性滥用核查
    q_intents = [str(x) for x in _as_list(pkg.get("queriesIntents")) if isinstance(x, str) and x]
    if any("android.intent.action.MAIN" in x for x in q_intents):
        out.append(_ev(
            "manifest", "5.7.2.1",
            "AndroidManifest <queries> 声明了 android.intent.action.MAIN，可在 Android 11+ 获取桌面已安装应用列表可见性",
            "核实是否配合 queryIntentActivities 在用户同意前或超范围枚举应用列表",
            "需实测", "high", source="manifest.queries.main",
        ))
    q_pkgs = [str(x) for x in _as_list(pkg.get("queriesPackages")) if isinstance(x, str) and x]
    if len(q_pkgs) >= 5:
        out.append(_ev(
            "manifest", "5.7.2.1",
            "AndroidManifest <queries> 定向声明查询 %d 个第三方应用包名（示例：%s）"
            % (len(q_pkgs), "、".join(q_pkgs[:5])),
            "核实定向探测目标应用是否属业务必需，并在隐私政策中披露",
            "需实测", "medium", source="manifest.queries.packages",
        ))

    # ContentProvider 静态注册抢跑风险（早于 Application.onCreate 与隐私弹窗）
    is_packed = bool(_as_dict(pkg.get("packer")).get("packed"))
    if not is_packed:
        risky_provs = []
        _sdk_index()
        max_k_segs = _cache.get("sdk_max_pkg_segs", 8)
        sdk_pkg_set = {
            str(pk).lower().replace("/", ".")
            for _, s, kind in _sdk_index() if kind == "pkg" and _is_collecting_sdk(s)
            for pk in (s.get("packages") or []) if pk
        }
        for c in _as_list(pkg.get("components")):
            if not isinstance(c, dict) or c.get("kind") != "provider":
                continue
            cname = str(c.get("name") or "")
            clow = cname.lower()
            if "androidx.startup.initializationprovider" in clow:
                risky_provs.append(cname)
                continue
            c_segs = _build_pkg_seg_set([clow], max_k_segs)
            if c_segs & sdk_pkg_set:
                risky_provs.append(cname)
        if risky_provs:
            out.append(_ev(
                "sdk-gate", "5.2.1.7",
                "Manifest 静态注册了可能早于 Application.onCreate 执行的第三方/初始化 ContentProvider（%d 个）：%s"
                % (len(risky_provs), "、".join(list(dict.fromkeys(risky_provs))[:5])),
                "冷启动（同意隐私政策前）抓包并 Hook ContentProvider.onCreate，确认未偷跑初始化或采集设备标识",
                "需实测", "high", source="manifest.provider.early",
            ))

    # dex 里的敏感 API 引用痕迹（比权限声明更强的调用证据）
    out.extend(_api_ref_evidence(pkg))
    # v2.1：DEX 1~2 层敏感调用链回溯
    out.extend(_call_chain_evidence(pkg))
    # v2.1：Manifest + DEX 自启动/关联启动与后台调度线索
    out.extend(_autostart_evidence(pkg))
    # v2.1：包内明文 HTTP 端点线索
    out.extend(_endpoint_evidence(pkg))
    # v2.2：加固壳/跨端容器、国内 SDK 合规前置门禁与启动期初始化、业务功能复合线索
    out.extend(_packer_evidence(pkg))
    out.extend(_sdk_gate_evidence(pkg, "android"))
    out.extend(_feature_evidence(pkg, "android"))
    # 声明了却找不到调用点的权限（5.4.1.2 的唯一静态线索；已加壳包内部自动跳过）
    out.extend(_perm_without_api_evidence(pkg))
    # 隐私政策入口有无
    out.extend(_policy_entry_evidence(pkg))
    # 第三方 SDK
    out.extend(_sdk_evidence(pkg, "android"))
    return out


def _call_chain_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    dg = _as_dict(pkg.get("dexGraph"))
    chains = [c for c in _as_list(dg.get("callChains")) if isinstance(c, dict)]
    out: List[Dict[str, Any]] = []
    for ch in chains[:40]:
        owner = str(ch.get("owner") or "app")
        owner_tag = "[SDK: %s]" % owner[4:] if owner.startswith("sdk:") else "[应用代码]"
        chain_txt = str(ch.get("chain") or "")
        label = str(ch.get("label") or ch.get("api") or "")
        info = str(ch.get("info") or "个人信息")
        for r in _as_list(ch.get("rules")):
            if not isinstance(r, str) or not r:
                continue
            out.append(_ev(
                "call-chain", r,
                "%s DEX %d 层调用链：%s（%s，涉及：%s）"
                % (owner_tag, int(ch.get("hops") or 1), chain_txt, label, info),
                "动态调试/抓包核对该调用链在同意隐私政策前或后台状态下是否被实际触发",
                str(ch.get("suggested") or "需实测"),
                "high" if int(ch.get("hops") or 1) >= 2 else "medium",
                source="chain:%s" % (ch.get("api") or chain_txt[:40]),
            ))
    return out


def _autostart_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    ast = _as_dict(pkg.get("autoStart"))
    if not ast or not ast.get("hasSignals"):
        return []
    out: List[Dict[str, Any]] = []
    perms = [str(p) for p in _as_list(ast.get("permissions")) if p]
    comps = [c for c in _as_list(ast.get("components")) if isinstance(c, dict)]
    sched = [s for s in _as_list(ast.get("schedulingCalls")) if isinstance(s, dict)]
    parts = []
    if perms:
        parts.append("权限 " + "、".join(p.rsplit(".", 1)[-1] for p in perms[:6]))
    if comps:
        c_desc = ["%s(%s)" % (c.get("name"), ",".join(str(a).rsplit(".", 1)[-1] for a in _as_list(c.get("actions"))[:3])) for c in comps[:4]]
        parts.append("自启动/唤醒组件 " + "、".join(c_desc))
    if sched:
        s_desc = ["%s→%s" % (s.get("caller"), s.get("api")) for s in sched[:4]]
        parts.append("后台调度 " + "、".join(s_desc))
    if parts:
        out.append(_ev(
            "autostart", "5.4.6.1",
            "检测到自启动/关联启动与后台唤醒候选线索：%s" % "；".join(parts),
            "在真机重启、熄屏及强停后观察是否发生非用户预期的自启动或关联唤醒行为",
            "需实测", "high" if (comps and (perms or sched)) else "medium",
            source="autostart",
        ))
    if sched:
        out.append(_ev(
            "autostart", "5.3.3.2",
            "DEX 含定时/常驻后台调度调用：%s" % "、".join(str(s.get("api")) for s in sched[:5]),
            "抓包确认应用退后台或息屏期间是否存在定时/静默个人信息采集",
            "需实测", "medium", source="autostart:schedule",
        ))
    return out


def _endpoint_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    eps = _as_dict(pkg.get("endpoints"))
    http_urls = [str(u) for u in _as_list(eps.get("httpUrls")) if isinstance(u, str) and u]
    if not http_urls:
        return []
    return [_ev(
        "endpoint", "5.8.6.1",
        "包内检出 %d 个明文 HTTP 端点（示例：%s）" % (len(http_urls), "、".join(http_urls[:4])),
        "抓包确认上述明文 HTTP 接口是否实际发送请求及是否传输个人信息或凭证",
        "倾向不符合", "high", source="endpoint:http",
    )]


def _macho_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    mc = _as_dict(pkg.get("macho"))
    syms = [s for s in _as_list(mc.get("sensitiveSymbols")) if isinstance(s, dict)]
    out: List[Dict[str, Any]] = []
    for s in syms[:40]:
        sym = str(s.get("symbol") or "")
        src = str(s.get("source") or "macho")
        label = str(s.get("label") or sym)
        info = str(s.get("info") or "个人信息")
        sug = str(s.get("suggested") or "需实测")
        conf = "high" if (sug == "倾向不符合" or src == "symtab") else "medium"
        for r in _as_list(s.get("rules")):
            if not isinstance(r, str) or not r:
                continue
            out.append(_ev(
                "macho-symbol", r,
                "Mach-O（%s）%s 检出 %s：%s（涉及：%s）" % (s.get("binary") or "main", src, sym, label, info),
                "动态调试/抓包核对该符号或选择器是否在用户同意后调用，并与政策及隐私清单核对",
                sug, conf, source="macho:%s" % sym,
            ))
    return out


def _ios_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    pkg = _as_dict(pkg)
    out: List[Dict[str, Any]] = []
    for u in _as_list(pkg.get("usage")):
        if not isinstance(u, dict) or not u.get("key"):
            continue
        ukey = str(u.get("key") or "")
        uapi = str(u.get("api") or "")
        uinfo = str(u.get("info") or "")
        text = str(u.get("text") or "").strip()
        vague = len(text) < _MIN_USAGE_LEN or bool(_VAGUE_USAGE.search(text))
        for r in IOS_USAGE_RULES:
            out.append(_ev(
                "usage", r,
                "Info.plist %s 已声明用途：「%s」（对应 %s，涉及 %s）"
                % (ukey, text, uapi, uinfo),
                "确认该用途说明是否与隐私政策中声明的处理目的、范围一致",
                "倾向符合" if not vague else "需实测",
                "high" if not vague else "medium",
                source=ukey,
            ))
        if vague:
            out.append(_ev(
                "usage", "5.1.3.6",
                "Info.plist %s 的用途说明过于笼统或过短：「%s」" % (ukey, text),
                "确认该文案是否为最终上架文案；用户看到的系统弹窗即此句，"
                "需能说明具体目的与信息类型",
                "倾向不符合", "high", source=ukey + ":vague",
            ))
        if isinstance(u.get("rule"), str) and u.get("rule"):
            out.append(_ev(
                "usage", u["rule"],
                "iOS 通过 %s 申请访问「%s」" % (uapi, uinfo),
                "抓包/实测确认该信息的采集范围、上传情况，与政策声明比对",
                "需实测", "high", source=ukey,
            ))

    for mu in _as_list(pkg.get("missingUsage")):
        if not isinstance(mu, dict):
            continue
        mkey = str(mu.get("key") or "")
        out.append(_ev(
            "usage-missing", "5.1.3.6",
            "Info.plist 未声明 %s（对应 %s，涉及 %s）"
            % (mkey, mu.get("api"), mu.get("info")),
            "确认 App 是否实际具备该采集能力；若政策声称会采而包内无用途说明，"
            "则该条成立（政策与实现不一致）",
            "需实测", "low", source=mkey + ":missing",
        ))

    # iOS 侧的 dex 等价物：Mach-O 里的敏感选择器引用与结构化符号表扫描
    out.extend(_api_ref_evidence(pkg))
    out.extend(_macho_evidence(pkg))
    out.extend(_endpoint_evidence(pkg))
    out.extend(_packer_evidence(pkg))
    out.extend(_sdk_gate_evidence(pkg, "ios"))
    out.extend(_feature_evidence(pkg, "ios"))
    # 隐私政策入口有无（IPA 同样要查：不少 App 的政策页是内嵌 H5）
    out.extend(_policy_entry_evidence(pkg))

    if pkg.get("trackingEnabled"):
        out.append(_ev("usage", "5.8.7.1",
                       "Info.plist 声明了 NSUserTrackingUsageDescription（申请 IDFA 跟踪授权）",
                       "确认定向推送使用的是否为可变更标识（IDFA+ATT 授权），"
                       "并是否提供关闭个性化推荐入口",
                       "需实测", "high", source="NSUserTrackingUsageDescription"))
    if pkg.get("atsAllowsArbitraryLoads"):
        out.append(_ev("manifest", "5.8.6.1",
                       "NSAppTransportSecurity.NSAllowsArbitraryLoads = true",
                       "抓包确认个人信息上传链路是否走明文 HTTP",
                       "倾向不符合", "high", source="ATS"))

    out.extend(_sdk_evidence(pkg, "ios"))
    out.extend(_privacy_manifest_evidence(pkg))

    for fw in _as_list(pkg.get("thirdPartyFrameworks")):
        if not isinstance(fw, str) or not fw:
            continue
        out.append(_ev(
            "framework", "5.1.3.3",
            "Frameworks 内含第三方框架 %s" % fw,
            "确认该框架的归属与采集行为，是否已在政策「第三方SDK」清单中披露",
            "需实测", "medium", source="framework:" + fw,
        ))
    return out


def _privacy_manifest_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    manifests = [m for m in _as_list(pkg.get("privacyManifests")) if isinstance(m, dict)]
    if not manifests:
        if pkg.get("privacyManifestMissing"):
            out.append(_ev(
                "privacy-manifest", "5.1.3.1",
                "包内未找到 PrivacyInfo.xcprivacy（iOS 17 隐私清单）",
                "确认构建 Xcode 版本与上架时间；2024 春季后上架/更新的应用应提供清单，"
                "缺失时需人工核对其数据收集声明是否与政策一致",
                "需实测", "low", source="privacyManifest:missing",
            ))
        return out

    for m in manifests:
        owner = str(m.get("owner") or "main")
        where = "主 App" if owner == "main" else "组件 %s" % owner
        for a in _as_list(m.get("accessedAPIs")):
            if not isinstance(a, dict):
                continue
            reasons = [str(r) for r in _as_list(a.get("reasons")) if r]
            out.append(_ev(
                "privacy-manifest", "5.7.3.1",
                "%s 的隐私清单声明使用 %s（理由码 %s）"
                % (where, a.get("label") or a.get("category"),
                   "、".join(reasons) or "未填"),
                "Required Reason API 是设备指纹的常见来源；核对其申报理由与实际用途，"
                "确认未用于跨应用用户关联",
                "需实测", "medium", source="xcprivacy:" + owner + ":" + str(a.get("category")),
            ))
        for c in _as_list(m.get("collectedDataTypes")):
            if not isinstance(c, dict):
                continue
            cats = "、".join(str(x) for x in _as_list(c.get("categories")) if x) or "未分类"
            out.append(_ev(
                "privacy-manifest", "5.1.3.1",
                "%s 的隐私清单声明收集：%s%s"
                % (where, cats,
                   "（用于跟踪）" if c.get("tracking") else
                   ("（与用户身份关联）" if c.get("linked") else "")),
                "与隐私政策的信息收集清单逐项比对，确认类别、关联性与用途一致",
                "需实测", "medium", source="xcprivacy:collect:" + owner + ":" + cats,
            ))
        domains = [str(d) for d in _as_list(m.get("trackingDomains")) if d]
        if m.get("tracking") or domains:
            if not pkg.get("trackingEnabled"):
                out.append(_ev(
                    "privacy-manifest", "5.8.7.1",
                    "%s 的隐私清单声明了跨应用跟踪（跟踪域 %s 个），"
                    "但 Info.plist 未声明 NSUserTrackingUsageDescription" % (where, len(domains)),
                    "确认是否启用 ATT 授权流程；声明跟踪却无 ATT 说明属政策与实现不一致",
                    "倾向不符合", "high", source="xcprivacy:tracking:" + owner,
                ))
            else:
                out.append(_ev(
                    "privacy-manifest", "5.8.7.1",
                    "%s 的隐私清单声明了跨应用跟踪（跟踪域：%s）"
                    % (where, "、".join(domains[:3]) or "未列出"),
                    "实测定向广告/个性化推荐是否使用可重置标识，并提供关闭入口",
                    "需实测", "high", source="xcprivacy:tracking:" + owner,
                ))
    return out


def _is_collecting_sdk(sdk: Dict[str, Any]) -> bool:
    collects = [str(c).strip() for c in (sdk.get("collects") or []) if str(c).strip()]
    if not collects:
        return False
    if all(("本身不采集" in c) or c.startswith("插件可能采集") or c == "无" for c in collects):
        return False
    return True


def _sdk_evidence(pkg: Dict[str, Any], platform: str) -> List[Dict[str, Any]]:
    """SDK 命中 → 披露义务与专项规则（通用非采集框架不触发披露义务）。"""
    out: List[Dict[str, Any]] = []
    sdks = _detect_sdks(pkg, platform)
    if not sdks:
        return out
    for sdk in sdks:
        if not _is_collecting_sdk(sdk):
            continue
        collects = [c for c in (sdk.get("collects") or []) if c]
        sanitized_collects = [_NON_BIOMETRIC_FP_RE.sub("设备标识", c) for c in collects]
        name = sdk.get("name") or sdk.get("id")
        rules = list(SDK_DISCLOSURE_RULES)
        rules += SDK_CATEGORY_RULES.get(sdk.get("category") or "", [])
        for token, hit_rules in COLLECT_RULES:
            hay = sanitized_collects if token == "指纹" else collects
            if any(token in c for c in hay):
                rules += hit_rules
        for r in dict.fromkeys(rules):
            out.append(_ev(
                "sdk", r,
                "包内含第三方 SDK：%s（%s，%s），采集：%s"
                % (name, sdk.get("vendor") or "-", sdk.get("category") or "-",
                   "、".join(collects[:5]) or "未标注"),
                "核对政策「第三方SDK」清单是否列出该 SDK 的名称、厂商、"
                "收集的信息类型与使用目的；并抓包确认其实际采集行为",
                "需实测", "high", source=sdk.get("id") or name,
            ))
    return out


def _so_match(so_name: str, key: str) -> bool:
    if not so_name or not key:
        return False
    if so_name == key:
        return True
    if "*" in key:
        return fnmatch.fnmatchcase(so_name, key)
    if key.endswith(".so") and so_name.endswith(".so"):
        stem = key[:-3]
        if len(stem) >= 6 and so_name.startswith((stem + "-", stem + "_", stem + "so-", stem + "so_")):
            return True
    return False


def _seg_match(hay: str, key: str) -> bool:
    """按点/斜杠分段边界判断 key 是否作为完整前缀段出现在 hay 里。

    为什么不用 `key in hay`：`com.mob` 会命中 `com.mobilebank` 这种真银行包名，
    把一家银行的 App 误判成装了 MobTech SDK。分段匹配要求命中位置的后一个字符
    必须是分隔符或结尾。
    """
    if not hay or not key:
        return False
    hay = hay.replace("/", ".")
    start = 0
    while True:
        i = hay.find(key, start)
        if i < 0:
            return False
        end = i + len(key)
        before_ok = i == 0 or hay[i - 1] == "."
        after_ok = end == len(hay) or hay[end] in ".:$"
        if before_ok and after_ok:
            return True
        start = i + 1


_VENDOR_SDK_PERM_PREFIXES = (
    "com.coloros.mcs.",
    "com.heytap.mcs.",
    "com.hihonor.push.",
    "com.meizu.flyme.push.",
    "com.asus.msa.",
)


def _build_pkg_seg_set(pkg_names: List[str], max_k_segs: int) -> set:
    """将包名/类名列表展开为点分段子路径集合，与 _seg_match(hay, key) 完全等价且支持 O(1) 查表。"""
    seg_set = set()
    limit = max(1, int(max_k_segs))
    for raw_n in set(pkg_names):
        if not raw_n:
            continue
        toks = raw_n.replace("/", ".").split(".")
        n_toks = len(toks)
        for a in range(n_toks):
            acc = ""
            for b in range(a, min(n_toks, a + limit)):
                tb = toks[b]
                cut = tb
                if ":" in cut:
                    cut = cut.split(":", 1)[0]
                if "$" in cut:
                    cut = cut.split("$", 1)[0]
                acc = cut if b == a else (acc + "." + cut)
                if acc:
                    seg_set.add(acc)
                if cut != tb:
                    break
    return seg_set


def _detect_sdks(pkg: Dict[str, Any], platform: str) -> List[Dict[str, Any]]:
    """按包名/类名/asset/so/framework/Manifest组件/厂商推送权限与破壳线索命中的 SDK。"""
    pkg = _as_dict(pkg)
    m_facts = _facts(pkg)
    rows = _sdk_index()
    max_k_segs = _cache.get("sdk_max_pkg_segs", 8)
    sdks_by_id = _cache.get("sdk_by_id", {})
    found: Dict[str, Dict[str, Any]] = {}

    pkg_names: List[str] = []
    pkg_names += [str(p).lower() for p in _as_list(pkg.get("packages")) if isinstance(p, str)]
    pkg_names += [str(p).lower() for p in _as_list(_as_dict(pkg.get("pierce")).get("jniPackages")) if isinstance(p, str)]
    pkg_names += [str(e).lower() for e in _as_list(pkg.get("entries")) if isinstance(e, str)]
    pkg_names += [str(fw).lower() for fw in _as_list(pkg.get("thirdPartyFrameworks")) if isinstance(fw, str)]
    for comp in _as_list(m_facts.get("components")):
        if not isinstance(comp, dict):
            continue
        for fld in ("name", "permission", "authorities"):
            val = comp.get(fld)
            if isinstance(val, str) and val:
                pkg_names.append(val.lower())
        for act in _as_list(comp.get("intentActions")):
            if isinstance(act, str) and act:
                pkg_names.append(act.lower())
    for perm in _as_list(m_facts.get("permissions")):
        if isinstance(perm, str) and perm:
            pl = perm.lower()
            if pl.startswith(_VENDOR_SDK_PERM_PREFIXES):
                pkg_names.append(pl)

    pkg_seg_set = _build_pkg_seg_set(pkg_names, max_k_segs)

    def _norm_asset_rel(s: str) -> str:
        rel = s.replace("\\", "/").strip("/").lower()
        return rel[len("assets/"):] if rel.startswith("assets/") else rel

    raw_assets = [str(a) for a in _as_list(pkg.get("assets")) if isinstance(a, str)]
    asset_rels = [_norm_asset_rel(a) for a in raw_assets]
    asset_names = [a.rsplit("/", 1)[-1].lower() for a in raw_assets]
    for fobj in _as_list(pkg.get("files")):
        fn = str(fobj.get("name") if isinstance(fobj, dict) else (fobj if isinstance(fobj, str) else "")).strip()
        if fn:
            fn_low = fn.lower()
            pkg_names.append(fn_low)
            pkg_seg_set.update(_build_pkg_seg_set([fn_low], max_k_segs))
            asset_rels.append(_norm_asset_rel(fn))
            asset_names.append(fn.rsplit("/", 1)[-1].lower())
    so_names = [str(s).rsplit("/", 1)[-1].lower() for s in _as_list(pkg.get("nativeLibs")) if isinstance(s, str)]
    for a in raw_assets:
        al = a.lower()
        if al.endswith(".so"):
            so_names.append(al.rsplit("/", 1)[-1])
    so_name_set = set(so_names)
    fw_stems = set()
    for f in _as_list(pkg.get("thirdPartyFrameworks")):
        if not isinstance(f, str) or not f:
            continue
        stem = f.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if stem.endswith(".framework"):
            stem = stem[:-len(".framework")]
        fw_stems.add(stem)
    for lfw in _as_list(_as_dict(pkg.get("macho")).get("linkedFrameworks")):
        if not isinstance(lfw, str) or not lfw:
            continue
        parts = lfw.replace("\\", "/").split("/")
        for seg in parts:
            sl = seg.lower()
            if sl.endswith(".framework") and len(sl) > len(".framework"):
                fw_stems.add(sl[:-len(".framework")])
    objc_classes = {
        str(c).lower() for c in _as_list(_as_dict(pkg.get("macho")).get("objcClasses"))
        if isinstance(c, str) and c
    }
    for sobj in _as_list(_as_dict(pkg.get("macho")).get("sensitiveSymbols")):
        if isinstance(sobj, dict) and sobj.get("symbol"):
            objc_classes.add(str(sobj["symbol"]).lower())
    bundle_names = {
        str(b).replace("\\", "/").rsplit("/", 1)[-1].lower()
        for b in _as_list(pkg.get("bundles")) if isinstance(b, str) and b
    }
    ohpm_names = {
        str(o).lower() for o in _as_list(pkg.get("ohpmPackages")) if isinstance(o, str) and o
    }

    eff_plat = "android" if platform == "app" else (
        "miniapp" if (platform == "harmony" and str(pkg.get("format") or "").lower() == "wxapkg") else platform
    )
    for key, sdk, kind in rows:
        sid = sdk.get("id") or key
        if sid in found:
            continue
        plats = sdk.get("platforms") or []
        if plats and eff_plat not in plats:
            continue
        hit = False
        if kind == "pkg":
            if ":" not in key and "$" not in key:
                hit = key.replace("/", ".") in pkg_seg_set
            else:
                hit = any(_seg_match(n, key) for n in pkg_names)
        elif kind == "asset":
            if "/" in key:
                k_rel = _norm_asset_rel(key)
                hit = any(r == k_rel or r.endswith("/" + k_rel) for r in asset_rels)
            else:
                hit = any(n == key or n.startswith(key) for n in asset_names)
        elif kind == "fw":
            k_fw = key[:-len(".framework")] if key.endswith(".framework") else key
            hit = k_fw in fw_stems
        elif kind == "objc":
            hit = key in objc_classes
        elif kind == "bundle":
            hit = key in bundle_names
        elif kind == "ohpm":
            hit = key in ohpm_names
        else:  # so
            if "*" not in key and key in so_name_set:
                hit = True
            else:
                hit = any(_so_match(n, key) for n in so_names)
        if hit:
            found[sid] = sdk

    # 合并静态破壳通道（resources.arsc 资源键前缀 + AndroidManifest <meta-data>）直接还原的 SDK
    for psid in _as_list(_as_dict(pkg.get("pierce")).get("sdkIds")):
        if not isinstance(psid, str) or not psid or psid in found:
            continue
        sdk = sdks_by_id.get(psid)
        if not sdk:
            continue
        plats = sdk.get("platforms") or []
        if plats and eff_plat not in plats:
            continue
        found[psid] = sdk
    return list(found.values())


_MINIAPP_INFRA_APIS = frozenset({
    "wx.request", "wx.uploadFile", "wx.getStorageSync", "wx.getFileSystemManager",
    "wx.getNetworkType", "wx.getSetting", "wx.openSetting",
    "wx.openPrivacyContract", "wx.getPrivacySetting",
    "wx.onNeedPrivacyAuthorization", "wx.requirePrivacyAuthorize",
})


def _miniapp_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    pkg = _as_dict(pkg)
    out: List[Dict[str, Any]] = []
    caps = [c for c in _as_list(pkg.get("capabilities")) if isinstance(c, dict)]
    privacy_hooks = {"wx.getPrivacySetting", "wx.onNeedPrivacyAuthorization",
                     "wx.requirePrivacyAuthorize"}
    undeclared_private = False

    for cap in caps:
        api = str(cap.get("api") or "")
        is_declared = cap.get("declared")
        if api not in _MINIAPP_INFRA_APIS:
            out.append(_ev(
                "capability", "5.1.3.6",
                "小程序代码引用了 %s（%s，出现 %s 次），requiredPrivateInfos %s"
                % (api, cap.get("desc") or cap.get("infoType") or "-",
                   cap.get("count"), "已声明" if is_declared else
                   ("未声明" if is_declared is False else "不适用/未配置")),
                "确认该接口的实际调用时机与授权流程，是否在调用前同步告知用户目的",
                "需实测", "high", source=api,
            ))
        if is_declared is False:
            undeclared_private = True
            out.append(_ev(
                "capability", "5.2.1.7",
                "%s 实际被引用但 app-config.json 的 requiredPrivateInfos 未声明" % api,
                "确认是否在用户同意隐私政策前即调用该接口",
                "倾向不符合", "high", source=api + ":undeclared",
            ))

    if undeclared_private and not _as_list(_as_dict(pkg.get("appConfig")).get("requiredPrivateInfos")):
        out.append(_ev(
            "capability", "5.2.1.7",
            "app-config.json 未配置 requiredPrivateInfos，但代码中存在必须声明的位置/地址类隐私接口调用",
            "确认隐私接口的声明与告知流程是否缺失",
            "倾向不符合", "medium", source="requiredPrivateInfos"))

    sdk_evs = _sdk_evidence(pkg, "miniapp")
    out.extend(sdk_evs)
    detected_names = set()
    for s in _detect_sdks(pkg, "miniapp"):
        detected_names.add(str(s.get("id") or "").lower())
        detected_names.add(str(s.get("name") or "").lower())

    for tp in _as_list(pkg.get("thirdParty")):
        if not isinstance(tp, dict):
            continue
        tp_name = str(tp.get("name") or "")
        tp_sig = str(tp.get("signature") or "")
        if any(tp_sig.lower() in dn or tp_name.lower() in dn for dn in detected_names if dn):
            continue
        out.append(_ev(
            "sdk", "5.1.3.3",
            "小程序代码命中第三方特征：%s（%s，%s 次）"
            % (tp.get("name"), tp.get("signature"), tp.get("count")),
            "核对政策第三方 SDK 清单是否披露该服务商",
            "需实测", "medium", source=tp.get("signature") or ""))

    if not _as_list(pkg.get("policyPages")):
        out.append(_ev(
            "capability", "5.1.1.3",
            "包内未发现隐私政策/协议页面（按文件名与内容特征扫描）",
            "在小程序内实际查找隐私政策入口，确认是否可正常访问",
            "需实测", "medium", source="policyPages"))

    # 微信小程序隐私协议接口与 __usePrivacyCheck__ 核查
    pc = _as_dict(pkg.get("privacyConfig"))
    apis = {str(c.get("api") or "") for c in caps}
    sensitive = {a for a in apis if a.startswith("wx.")} - _MINIAPP_INFRA_APIS
    if sensitive and pc.get("usePrivacyCheck") is False:
        out.append(_ev(
            "miniapp-privacy", "5.2.1.7",
            "小程序引用了 %d 个敏感隐私接口，但 app-config.json 显式配置了 __usePrivacyCheck__: false（关闭了微信隐私弹窗校验）" % len(sensitive),
            "核实首次调用敏感接口前是否通过自定义方式完成明确弹窗同意并同步告知目的",
            "倾向不符合", "high", source="miniapp:usePrivacyCheck",
        ))
    elif sensitive and not (apis & privacy_hooks) and not pc.get("hasAgreeButton"):
        out.append(_ev(
            "miniapp-privacy", "5.2.1.7",
            "代码引用了 %d 个隐私相关接口，但未发现隐私协议三件套（getPrivacySetting / onNeedPrivacyAuthorization / requirePrivacyAuthorize）或 agreePrivacyAuthorization 同意按钮" % len(sensitive),
            "实测首次调用敏感接口前是否弹出隐私授权提示；未接入官方隐私协议流程时，需确认宿主是否统一兜底",
            "需实测", "medium", source="privacyProtocol:missing"))
    out.extend(_endpoint_evidence(pkg))
    out.extend(_packer_evidence(pkg))
    out.extend(_feature_evidence(pkg, "miniapp"))
    return out


def _packer_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    packer = _as_dict(pkg.get("packer"))
    if not packer:
        return []
    out: List[Dict[str, Any]] = []
    if packer.get("packed"):
        pnames = "、".join(str(x) for x in _as_list(packer.get("packers"))[:4] if x)
        msg = str(packer.get("warning") or ("检出加固壳：%s（原始 DEX 字节码受保护，存在静态分析盲区）" % pnames))
        out.append(_ev(
            "packer", "5.8.4.4", msg,
            "使用真机抓包/动态 Hook 复核脱壳后的真实 SDK 初始化与个人信息采集行为",
            "需实测", "high", source="packer:%s" % (pnames or "detected"),
        ))
        out.append(_ev(
            "packer", "5.2.1.4",
            "安装包已加固（%s），静态扫描无法覆盖壳内真实业务调用，需动态实测确认" % (pnames or "未知加固壳"),
            "在真机冷启动同意前后抓包，补充确认实际采集字段",
            "需实测", "medium", source="packer:blindspot",
        ))
    cross_apis = [str(x) for x in _as_list(packer.get("crossPlatformApis")) if isinstance(x, str) and x]
    fws = [str(x) for x in _as_list(packer.get("frameworks")) if isinstance(x, str) and x]
    if cross_apis:
        out.append(_ev(
            "packer", "5.1.3.1",
            "跨端框架（%s）检出敏感插件/JS 通道调用：%s"
            % ("、".join(fws[:3]) or "跨端容器", "、".join(cross_apis[:6])),
            "核对跨端页面及原生插件触发的隐私采集时机与政策披露一致性",
            "需实测", "medium", source="packer:cross-apis",
        ))
    return out


def _sdk_gate_evidence(pkg: Dict[str, Any], platform: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    gates = (
        _as_list(_as_dict(pkg.get("dexGraph")).get("sdkComplianceGates"))
        + _as_list(_as_dict(pkg.get("macho")).get("sdkComplianceGates"))
    )
    for g in gates:
        if not isinstance(g, dict):
            continue
        status = str(g.get("status") or "")
        sug = str(g.get("suggested") or ("倾向不符合" if status == "missing" else "需实测"))
        detail = str(g.get("detail") or "")
        conf = "high" if (status == "missing" and sug == "倾向不符合") else "medium"
        for r in _as_list(g.get("rules")):
            if not isinstance(r, str) or not r:
                continue
            out.append(_ev(
                "sdk-gate", r, detail,
                "核实代码是否在调用该 SDK 初始化/定位前先展示隐私弹窗并调用官方合规前置接口；动态抓包确认同意前无请求",
                sug, conf, source="sdk-gate:%s:%s" % (g.get("sdkId") or "sdk", status),
            ))

    for er in _as_list(_as_dict(pkg.get("dexGraph")).get("earlyInitRisks"))[:15]:
        if not isinstance(er, dict):
            continue
        detail = str(er.get("detail") or er.get("chain") or "")
        for r in _as_list(er.get("rules")):
            if not isinstance(r, str) or not r:
                continue
            out.append(_ev(
                "sdk-gate", r, detail,
                "冷启动（同意隐私政策前）抓包核对该 Application 启动期调用是否触发设备标识采集或联网上报",
                "需实测", "high", source="early-init:%s" % (er.get("api") or "app"),
            ))
    return out


def _feature_evidence(pkg: Dict[str, Any], platform: str) -> List[Dict[str, Any]]:
    feats = _as_list(pkg.get("features"))
    if not feats:
        try:
            from .features import extract_business_features
            sdks = _detect_sdks(_facts(pkg), platform)
            feats = extract_business_features(pkg, platform, detected_sdks=sdks)
        except Exception:
            feats = []
    out: List[Dict[str, Any]] = []
    for ft in feats:
        if not isinstance(ft, dict):
            continue
        fid = str(ft.get("id") or "")
        summary = str(ft.get("summary") or "")
        if fid == "ads_shake" and ft.get("hasShakeSignal"):
            msg = "复合业务功能线索「%s」：同时检出广告 SDK 与运动传感器调用（%s），存在摇一摇/扭一扭跳转广告风险" % (
                ft.get("name") or fid, summary
            )
            for r in ("5.7.10.1", "5.5.3.1"):
                out.append(_ev(
                    "feature", r, msg,
                    "在开屏及广告位场景实测摇晃/倾斜设备，核查是否存在误触跳转及是否提供关闭摇一摇入口",
                    "需实测", "high", source="feature:ads_shake",
                ))
        elif fid == "onekey_login":
            msg = "复合业务功能线索「%s」（%s）" % (ft.get("name") or fid, summary)
            for r in ("5.1.3.1", "5.7.3.1"):
                out.append(_ev(
                    "feature", r, msg,
                    "核实一键登录页是否单独告知并展示对应运营商认证服务条款，且未经同意不得预取号",
                    "需实测", "medium", source="feature:onekey_login",
                ))
        elif fid == "biometric_kyc":
            msg = "复合业务功能线索「%s」（%s）" % (ft.get("name") or fid, summary)
            for r in ("5.2.2.1", "5.7.8.1"):
                out.append(_ev(
                    "feature", r, msg,
                    "确认人脸/实人核身是否取得单独同意、明示存储期限及是否提供替代验证方式",
                    "需实测", "high", source="feature:biometric_kyc",
                ))
        elif fid == "ocr_identity":
            msg = "复合业务功能线索「%s」（%s）" % (ft.get("name") or fid, summary)
            for r in ("5.2.2.1", "5.7.9.1"):
                out.append(_ev(
                    "feature", r, msg,
                    "确认身份证/银行卡等 OCR 识别是否在本地完成或明示上传云端，并取得用户单独同意",
                    "需实测", "high", source="feature:ocr_identity",
                ))
    return out


def _harmony_evidence(pkg: Dict[str, Any]) -> List[Dict[str, Any]]:
    pkg = _as_dict(pkg)
    out: List[Dict[str, Any]] = []
    for hp in _as_list(pkg.get("harmonyPermissions")):
        if not isinstance(hp, dict) or not hp.get("name"):
            continue
        pname = str(hp["name"])
        label = str(hp.get("label") or pname.rsplit(".", 1)[-1])
        info = str(hp.get("info") or "个人信息")
        for r in _as_list(hp.get("rules")):
            if isinstance(r, str) and r:
                out.append(_ev(
                    "permission", r,
                    "module.json 声明了 %s（%s），涉及：%s%s"
                    % (pname, label, info, ("，用途说明：" + str(hp["reason"])) if hp.get("reason") else ""),
                    "真机实测该权限申请时机与授权提示，确认与隐私政策声明一致且未在同意前调用",
                    "需实测", "high", source=pname,
                ))
    for mr in _as_list(pkg.get("missingPermissionReasons")):
        if not isinstance(mr, dict) or not mr.get("name"):
            continue
        out.append(_ev(
            "usage-missing", "5.1.3.6",
            "module.json 申请了敏感权限 %s（%s），但未填写 reason 用途说明字段"
            % (mr["name"], mr.get("label") or ""),
            "在 module.json 中补齐明确具体的 reason 文案（说明业务场景与用途），避免被应用市场驳回",
            "倾向不符合", "high", source="hap:reason:" + str(mr["name"]),
        ))
    exported = [
        c for c in _as_list(pkg.get("components"))
        if isinstance(c, dict) and c.get("exported") and not c.get("permission")
    ]
    if exported:
        names = "、".join(str(c.get("name") or "?") for c in exported[:6])
        out.append(_ev(
            "manifest", "5.8.6.1",
            "导出且未配置权限保护的 Ability/Extension %d 个（%s），其他应用可尝试拉起"
            % (len(exported), names),
            "核实导出组件的校验逻辑，确认不会泄露个人信息或被任意应用恶意拉起",
            "需实测", "high", source="hap:exported",
        ))
    out.extend(_api_ref_evidence(pkg))
    out.extend(_endpoint_evidence(pkg))
    out.extend(_policy_entry_evidence(pkg))
    out.extend(_sdk_evidence(pkg, "harmony"))
    out.extend(_feature_evidence(pkg, "harmony"))
    return out


def _cross_check_features(policy: str, pkg: Dict[str, Any], platform: str,
                          findings: List[Dict[str, Any]]) -> None:
    if not policy:
        return
    feats = _as_list(pkg.get("features"))
    if not feats:
        try:
            from .features import extract_business_features
            sdks = _detect_sdks(_facts(pkg), platform)
            feats = extract_business_features(pkg, platform, detected_sdks=sdks)
        except Exception:
            feats = []
    pol_low = policy.lower()
    missing_names: List[str] = []
    for ft in feats:
        if not isinstance(ft, dict) or not ft.get("crossCheck"):
            continue
        terms = [str(t).lower() for t in _as_list(ft.get("policyTerms")) if isinstance(t, str) and t]
        if terms and not any(t in pol_low for t in terms):
            missing_names.append(str(ft.get("name") or ft.get("id") or ""))
    if missing_names:
        findings.append(_ev(
            "cross", "5.1.3.1",
            "包内提取出以下业务功能画像，但隐私政策全文未检出对应场景说明：%s" % "、".join(missing_names[:6]),
            "核对隐私政策各业务功能章节是否遗漏对应场景及所收集个人信息范围说明",
            "倾向不符合", "medium", source="feature-coverage",
        ))


# ---------------------------------------------------------------------------
# 政策交叉核对
# ---------------------------------------------------------------------------

_NAME_SPLIT = re.compile(r"[（(].*?[）)]")
_UMBRELLA_VENDORS = frozenset({
    "腾讯", "华为", "小米", "百度", "阿里", "阿里巴巴", "字节", "字节跳动",
    "网易", "京东", "快手", "魅族", "谷歌", "开源", "google", "oppo", "vivo",
})


def _sdk_mentioned(sdk: Dict[str, Any], policy: str) -> bool:
    """政策里有没有提到这个 SDK。

    判据从严：必须出现「名称主干」或「具体厂商」，只出现 `设备信息` 或母品牌名不算。
    """
    if not policy:
        return False
    text = policy.lower()
    name = sdk.get("name") or ""
    stems = {s.strip() for s in _NAME_SPLIT.split(name) if len(s.strip()) >= 2}
    for m in re.findall(r"[（(](.*?)[）)]", name):
        ms = m.strip()
        if len(ms) >= 3 and ms.lower() not in _UMBRELLA_VENDORS:
            stems.add(ms)
    vendor = sdk.get("vendor") or ""
    for part in re.split(r"[/、,，]", vendor):
        ps = part.strip()
        if len(ps) >= 2 and ps.lower() not in _UMBRELLA_VENDORS:
            stems.add(ps)
    for sid in [sdk.get("id") or ""]:
        if sid:
            stems.add(sid)
    for stem in stems:
        if not stem or stem.isdigit():
            continue
        sl = stem.lower()
        if stem.isascii():
            if re.search(r"(?<![A-Za-z0-9_])" + re.escape(sl) + r"(?![A-Za-z0-9_])", text):
                return True
        elif sl in text:
            return True
    return False


# 信息类型 → 政策里的「人话检索词」。
# 用途：包里确实能采某类信息，而政策全文连一个同义词都没出现 →
# 5.1.3.1（未说明各业务功能收集的个人信息）/ 5.1.3.3（SDK 收集规则未告知）
# 就有了方向性依据。这是**唯一**能做静态交叉核对的强判据，所以要做得准。
# 检索词一律取政策里真实会写的说法，不收「信息」「数据」这类泛词。
_INFO_TERMS: Dict[str, List[str]] = {
    "位置信息": ["位置信息", "定位", "行踪轨迹", "地理位置", "精确位置", "粗略位置", "常去地点", "经纬度"],
    "通讯录": ["通讯录", "联系人", "手机通讯录"],
    "短信": ["短信", "验证码", "短信息"],
    "通话记录": ["通话记录", "通信记录", "通话信息"],
    "相册": ["相册", "图片", "照片", "媒体文件", "图库"],
    "摄像头": ["摄像头", "相机", "拍摄"],
    "麦克风": ["麦克风", "录音", "语音"],
    "日历": ["日历", "日程"],
    "设备标识": ["设备标识", "设备信息", "IMEI", "IMSI", "MAC地址", "OAID",
                 "IDFA", "IDFV", "设备唯一标识", "Android ID", "广告标识",
                 "设备供应商标识", "供应商标识"],
    "应用列表": ["应用列表", "已安装应用", "软件列表", "应用信息"],
    "剪贴板": ["剪贴板"],
    "传感器": ["传感器", "加速度", "陀螺仪", "重力感应"],
    "生物识别": ["生物识别", "指纹", "人脸", "面容"],
    "账号信息": ["账号", "账户", "注册信息"],
    "健康数据": ["健康", "体征", "心率", "血氧", "运动数据"],
    "蓝牙": ["蓝牙", "周边设备", "附近设备"],
}
# 上位词：单独出现时不足以证明披露了该类信息，但足以说明「方向没判反」，
# 所以只用于避免误报「未提及」，不用于证明「已披露」。
_LOOSE_TERMS: Dict[str, List[str]] = {
    "设备标识": ["设备"],
    "账号信息": ["账户", "帐号"],
    "健康数据": ["健康"],
}


# 归类顺序：越具体的越先匹配。相机用途说明里通常也写着「照片」，
# 若「相册」先匹配就会把相机误判成相册，凭空造出一条「未提及相册」。
_KIND_ORDER = [
    "摄像头", "麦克风", "生物识别", "剪贴板", "应用列表", "通讯录", "短信",
    "通话记录", "日历", "传感器", "蓝牙", "健康数据", "位置信息", "相册",
    "设备标识", "账号信息",
]


def _canonical_kind(info: str) -> str:
    """把一句「人话信息描述」归到 _INFO_TERMS 的规范类别上。

    iOS 的用途说明、dex 的 API 标签给的是长描述（「摄像头画面、拍摄的照片与
    视频」），不是规范类别名；直接拿它去查 _INFO_TERMS 必然查不到，
    会把它一律判成「政策未提及」，凭空制造一堆倾向不符合。
    """
    if not info:
        return ""
    if info in _INFO_TERMS:
        return info
    for kind in _KIND_ORDER:
        if any(t in info for t in _INFO_TERMS.get(kind, [])):
            return kind
    return ""


def _policy_mentions_info(policy: str, kind: str) -> bool:
    """政策里有没有提到这类信息。

    判据从严：必须命中 _INFO_TERMS 里的专指说法之一。
    为了不误伤，`设备标识` 额外接受 `设备`、`账号信息` 额外接受 `账户` 这类
    上位词——写了「设备信息」的 App 通常确实在收集标识，方向不能判反。
    """
    if not policy:
        return True  # 没给政策就无从比对，按「已披露」处理，绝不因此扣分
    text = policy.lower()
    for t in _INFO_TERMS.get(kind, []):
        if t.lower() in text:
            return True
    for weak in _LOOSE_TERMS.get(kind, []):
        if weak.lower() in text:
            return True
    return False


def _collect_info_kinds(pkg: Dict[str, Any], platform: str) -> Dict[str, List[str]]:
    """从包内事实里推出「这个包能采哪些类信息」及其来源。"""
    pkg = _facts(pkg)
    kinds: Dict[str, List[str]] = {}

    def add(kind: str, src: str) -> None:
        kinds.setdefault(kind, [])
        if src not in kinds[kind]:
            kinds[kind].append(src)

    _PERM_CAT_MAP = {
        "拍摄": "摄像头",
        "录音": "麦克风",
        "设备信息": "设备标识",
        "存储文件": "",
        "其他": "",
    }
    pm = _perm_map()
    for perm in _as_list(pkg.get("permissions")):
        if not isinstance(perm, str) or not perm:
            continue
        meta = pm.get(perm.lower()) or {}
        cat_raw = str(meta.get("personalInfoCategory") or "").strip()
        k = ""
        if cat_raw:
            k = _PERM_CAT_MAP[cat_raw] if cat_raw in _PERM_CAT_MAP else _canonical_kind(cat_raw)
        if not k and cat_raw not in _PERM_CAT_MAP:
            k = _canonical_kind(" ".join(str(x) for x in _as_list(meta.get("infoTypes"))))
        if k:
            add(k, "权限 " + perm.rsplit(".", 1)[-1])

    for u in _as_list(pkg.get("usage")):
        if not isinstance(u, dict):
            continue
        k = _canonical_kind(str(u.get("info") or ""))
        if k:
            add(k, "Info.plist " + str(u.get("key") or ""))
    for ref in _as_list(_as_dict(pkg.get("apiRefs")).get("hits")):
        if not isinstance(ref, dict):
            continue
        k = _canonical_kind(str(ref.get("info") or ""))
        if k:
            add(k, "API " + str(ref.get("marker") or ""))
    for cap in _as_list(pkg.get("capabilities")):
        if not isinstance(cap, dict):
            continue
        api = str(cap.get("api") or "")
        if not api or api in _MINIAPP_INFRA_APIS:
            continue
        k = _canonical_kind(str(cap.get("infoType") or "") + " " + str(cap.get("desc") or ""))
        if k:
            add(k, "小程序接口 " + api)
    for pc in _as_list(pkg.get("privacyCollected")):
        if not isinstance(pc, dict):
            continue
        for cat in _as_list(pc.get("categories")):
            k = _canonical_kind(str(cat))
            if k:
                add(k, "iOS 隐私清单 " + str(cat))
    return kinds


def _cross_check_info(policy: str, pkg: Dict[str, Any], platform: str,
                      findings: List[Dict[str, Any]]) -> None:
    """包内采集能力 vs 政策是否提及该类信息。就地补证据，不改 conclusion。

    **只加「倾向不符合」的方向与证据，绝不直接判不符合**：政策可能用我们
    没想到的同义词，也可能真的没写但用户实际不到那个功能。方向错了比没有
    结论更坏，所以这里一律留「需实测」之外的余地 —— 见每条 evidence 的措辞。
    """
    if not policy:
        return
    kinds = _collect_info_kinds(pkg, platform)
    missing = [(k, v) for k, v in kinds.items() if not _policy_mentions_info(policy, k)]
    if not missing:
        return
    detail = "；".join("%s（来源 %s）" % (k, "、".join(v[:3])) for k, v in missing[:6])
    findings.append(_ev(
        "cross", "5.1.3.1",
        "包内具备采集以下信息的能力，但政策全文中未出现对应说法：%s" % detail,
        "逐项核对政策是否用其他措辞覆盖了这些信息类型（含第三方SDK章节）；"
        "若确实未覆盖，则 5.1.3.1 与 5.1.3.3 成立",
        "倾向不符合", "medium", source="info-coverage",
    ))


def _cross_check(findings: List[Dict[str, Any]], pkg: Dict[str, Any],
                 platform: str, policy: str) -> None:
    """政策文本与包内 SDK/thirdParty 事实比对：没提 = 5.1.3.3 基本成立。就地改 suggested。"""
    pkg = _as_dict(pkg)
    sdks = [s for s in _detect_sdks(pkg, platform) if _is_collecting_sdk(s)]
    detected_names = set()
    for s in sdks:
        detected_names.add(str(s.get("id") or "").lower())
        detected_names.add(str(s.get("name") or "").lower())
    tps = []
    for t in _as_list(pkg.get("thirdParty")):
        if not isinstance(t, dict):
            continue
        tp_sig = str(t.get("signature") or "")
        tp_name = str(t.get("name") or "")
        if any((tp_sig and tp_sig.lower() in dn) or (tp_name and tp_name.lower() in dn) for dn in detected_names if dn):
            continue
        tps.append(t)

    if sdks or tps:
        missing_sdks = [s for s in sdks if not _sdk_mentioned(s, policy)]
        present_sdks = [s for s in sdks if _sdk_mentioned(s, policy)]
        missing_tps = []
        present_tps = []
        for tp in tps:
            sig = str(tp.get("signature") or "")
            name = str(tp.get("name") or "")
            mentioned = _sdk_mentioned({"name": name, "id": sig}, policy)
            if mentioned:
                present_tps.append(tp)
            else:
                missing_tps.append(tp)
            for f in findings:
                if f["no"] == "5.1.3.3" and f["kind"] == "sdk" and f["source"] == sig:
                    if mentioned:
                        f["suggested"] = "倾向符合"
                        f["evidence"] += "｜政策中已提及该第三方服务商"
                    else:
                        f["suggested"] = "倾向不符合"
                        f["confidence"] = "high"
                        f["evidence"] += "｜政策全文未出现该第三方服务商"
                        f["ask"] = "在政策「第三方SDK」章节补充该服务商的名称、收集的信息类型与使用目的"

        for f in findings:
            if f["no"] != "5.1.3.3" or f["kind"] != "sdk":
                continue
            sid = f["source"]
            sdk = next((s for s in sdks if (s.get("id") or "") == sid), None)
            if sdk is None:
                continue
            if sdk in missing_sdks:
                f["suggested"] = "倾向不符合"
                f["confidence"] = "high"
                f["evidence"] += "｜政策全文未出现该 SDK 的名称或厂商"
                f["ask"] = ("在政策「第三方SDK」章节补充该 SDK 的名称、厂商、"
                            "收集的信息类型与使用目的")
            else:
                f["suggested"] = "倾向符合"
                f["evidence"] += "｜政策中已提及该 SDK"

        total_count = len(sdks) + len(tps)
        missing_count = len(missing_sdks) + len(missing_tps)
        present_count = len(present_sdks) + len(present_tps)
        if sdks and findings and missing_count:
            miss_names = [s.get("name") or s.get("id") for s in missing_sdks]
            miss_names += [str(t.get("name") or t.get("signature")) for t in missing_tps]
            names = "、".join(str(x) for x in miss_names[:8])
            findings.append(_ev(
                "sdk", "5.8.4.3",
                "包内共检出 %d 个第三方 SDK/服务商，其中 %d 个未在政策中出现：%s"
                % (total_count, missing_count, names),
                "核对「已收集个人信息清单」与「与第三方共享个人信息清单」是否覆盖上述 SDK",
                "倾向不符合", "high", source="sdk-coverage",
            ))
        elif sdks and findings and present_count:
            findings.append(_ev(
                "sdk", "5.8.4.3",
                "包内检出的 %d 个第三方 SDK/服务商均能在政策中找到对应披露" % total_count,
                "抽查披露内容与实际采集行为是否一致（信息类型、目的）",
                "倾向符合", "medium", source="sdk-coverage",
            ))

    # v2.1：包内提取的网络域名与政策文本交叉比对
    domains = [str(d).lower() for d in _as_list(_as_dict(pkg.get("endpoints")).get("domains")) if isinstance(d, str) and d]
    if domains and policy:
        pol_low = policy.lower()
        multi_tlds = ("com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "co.jp", "com.hk", "com.tw")
        unmentioned = []
        for dom in domains:
            if dom in pol_low:
                continue
            parts = dom.split(".")
            if len(parts) >= 2 and not all(p.isdigit() for p in parts):
                suffix2 = ".".join(parts[-2:])
                reg_dom = ".".join(parts[-3:]) if (len(parts) >= 3 and suffix2 in multi_tlds) else suffix2
                if reg_dom and reg_dom in pol_low:
                    continue
            unmentioned.append(dom)
        if unmentioned:
            findings.append(_ev(
                "endpoint", "5.1.3.3",
                "包内检出未在隐私政策正文中直接出现的网络域名（前 %d 个）：%s"
                % (min(6, len(unmentioned)), "、".join(unmentioned[:6])),
                "抓包核对这些域名归属（自有业务域还是第三方 SDK 域名），若属第三方需确认是否已披露",
                "需实测", "medium", source="endpoint:domains",
            ))


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------

def evaluate(pkg: Dict[str, Any], platform: str = "android",
             policy: Optional[str] = None) -> List[Dict[str, Any]]:
    """把包内事实摊成「规则号 → 证据」清单。

    返回按规则号聚合后的列表，每条：
      no / title / kind（取该组最强证据的种类）/ conclusion（恒 PENDING）
      / suggested / confidence / evidence（字符串列表）/ ask / sources
    """
    if not isinstance(pkg, dict):
        return []
    raw: List[Dict[str, Any]] = []
    fmt = str(pkg.get("format") or "").lower()
    if pkg.get("error") and not (_as_list(pkg.get("permissions")) or _as_list(pkg.get("usage"))):
        return []
    if platform_mismatch(pkg, platform):
        want = _FORMAT_PLATFORM.get(fmt)
        if want:
            platform = want[0]

    if fmt == "ipa":
        raw = _ios_evidence(pkg)
    elif fmt == "hap":
        raw = _harmony_evidence(pkg)
    elif fmt == "wxapkg":
        raw = _miniapp_evidence(pkg)
    else:
        raw = _android_evidence(pkg)

    if policy:
        _cross_check(raw, pkg, platform, policy)
        _cross_check_info(policy, pkg, platform, raw)
        _cross_check_features(policy, pkg, platform, raw)

    known = _known_rules(platform)
    order = {"high": 3, "medium": 2, "low": 1}
    rank = {"倾向不符合": 3, "需实测": 2, "倾向符合": 1}
    grouped: Dict[str, Dict[str, Any]] = {}
    bad_evs: Dict[str, List[str]] = {}
    other_evs: Dict[str, List[str]] = {}
    for item in raw:
        no = item["no"]
        if known is not None and no not in known:
            continue          # 该平台口径没有这条，丢掉不硬套
        ev_text = item["evidence"]
        is_bad = item["suggested"] == "倾向不符合"
        g = grouped.get(no)
        if g is None:
            grouped[no] = {
                "no": no,
                "title": (known or {}).get(no, ""),
                "kind": item["kind"],
                "conclusion": "待核实",
                "suggested": item["suggested"],
                "confidence": item["confidence"],
                "evidence": [],
                "ask": item["ask"],
                "sources": [item["source"]] if item.get("source") else [],
            }
            bad_evs[no] = [ev_text] if is_bad else []
            other_evs[no] = [] if is_bad else [ev_text]
            continue
        if is_bad:
            if ev_text not in bad_evs[no]:
                bad_evs[no].append(ev_text)
        else:
            if ev_text not in other_evs[no] and ev_text not in bad_evs[no]:
                other_evs[no].append(ev_text)
        if item.get("source") and item["source"] not in g["sources"]:
            g["sources"].append(item["source"])
        # 组内取最强方向：倾向不符合 > 需实测 > 倾向符合；升级为倾向不符合时同步提升 kind 与 ask
        if rank.get(item["suggested"], 0) > rank.get(g["suggested"], 0):
            if is_bad:
                g["kind"] = item["kind"]
                g["ask"] = item["ask"]
            g["suggested"] = item["suggested"]
        if order.get(item["confidence"], 0) > order.get(g["confidence"], 0):
            g["confidence"] = item["confidence"]

    for no, g in grouped.items():
        merged_ev: List[str] = []
        seen_ev = set()
        for e in bad_evs[no] + other_evs[no]:
            if e not in seen_ev:
                seen_ev.add(e)
                merged_ev.append(e)
        g["evidence"] = merged_ev

    out = sorted(grouped.values(), key=lambda x: _no_key(x["no"]))
    for g in out:
        g["evidenceCount"] = len(g["evidence"])
    return out


def _no_key(no: str):
    return [int(x) if x.isdigit() else 0 for x in no.split(".")]


# 包格式 → 它只能落在哪个口径上。选错口径不能静默出结果：
# 用 iOS 的 184 项去衡量一个 APK，得到的清单既不对应 App 平台，也无法写进报告。
_FORMAT_PLATFORM = {
    "apk": ("android", "APK"),
    "ipa": ("ios", "IPA"),
    "hap": ("harmony", "鸿蒙 HAP 安装包"),
    "wxapkg": ("miniapp", "微信小程序包"),
}


def platform_mismatch(pkg: Dict[str, Any], platform: str) -> str:
    """口径与包格式不一致时返回一句人话，一致或无法判定时返回空串。"""
    fmt = str(pkg.get("format") or "").lower() if isinstance(pkg, dict) else ""
    want = _FORMAT_PLATFORM.get(fmt)
    if not want:
        return ""                      # zip/dex/unknown 不参与判定
    want_platform, label = want
    if platform == want_platform:
        return ""
    # android 与历史 app 口径共用同一套规则库，视为一致
    if want_platform == "android" and platform == "app":
        return ""
    return ("解析出的是%s，但当前检测口径是「%s」；请把平台口径切到「%s」再判定，"
            "否则证据与规则库对不上。" % (label, platform, want_platform))


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """工作清单的统计。total/hit 是同义词（历史字段名），byKind 按证据种类分组。"""
    by_kind: Dict[str, int] = {}
    by_suggest: Dict[str, int] = {}
    valid_findings = [f for f in _as_list(findings) if isinstance(f, dict)]
    for f in valid_findings:
        kind = f.get("kind") or "未知"
        suggested = f.get("suggested") or "需实测"
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_suggest[suggested] = by_suggest.get(suggested, 0) + 1
    return {
        "total": len(valid_findings),
        "hit": len(valid_findings),
        "byKind": by_kind,
        "bySuggested": by_suggest,
        "highConfidence": sum(1 for f in valid_findings if f.get("confidence") == "high"),
        "suspectedNonconform": sum(
            1 for f in valid_findings if f.get("suggested") == "倾向不符合"),
        "note": "均为待核实证据，不构成结论；运行时行为需抓包确认",
    }


__all__ = ["evaluate", "summarize", "platform_mismatch"]
