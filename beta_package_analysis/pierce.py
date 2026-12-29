# -*- coding: utf-8 -*-
"""APK 静态破壳四通道提取引擎（纯标准库、只读、有界预算）。

面向加固/VMP/多 DEX 超大商业安装包，在不执行任何不可信代码的前提下，
通过四个独立静态通道穿透壳层盲区：
  1. `resources.arsc` 二进制资源表破壳：
     - 解码全局 `ResStringPool`（UTF-8 / UTF-16LE）喂给隐私入口与端点扫描；
     - 精确解析 `@0xPPTTEEEE` 资源引用（兼容标准 32 位 / `FLAG_OFFSET16` / `FLAG_SPARSE`
       及 AAPT2 `FLAG_COMPACT`），解决混淆 `res/xml/*.xml` 下的 `networkSecurityConfig` 定位；
     - 扫描 `RES_TABLE_PACKAGE` 键字符串池中的高置信度第三方 SDK 资源前缀与摇一摇资源特征。
  2. `AndroidManifest.xml` `<meta-data>` 破壳：
     - 根据确定性 SDK AppKey / 配置键还原加密 DEX 内的 SDK 集成清单；
     - 还原部分加载器/壳标注的 `realApplication` 原始入口类名。
  3. 伪装/嵌套 DEX 与原生 JNI `.so` 破壳：
     - 探测 `assets/*` 下以 `dex\\n` 开头的伪装 DEX 或内嵌 `.jar/.zip/.apk` 插件里的 `*.dex`；
     - 加固/VMP 场景下按单 ABI 切片扫描非引擎 `.so`，提取 JNI `apiRefs`、类描述符与后端域名。
  4. 国内加固壳与 DEX-VMP 特征矩阵（见 `features.py`）。
"""
from __future__ import annotations

import io
import struct
import warnings
import zipfile
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from . import endpoints as endpoints_mod
from .axml import AxmlError, _StringPool
from .dex import _TYPE_DESC, _record_match
from .limits import ZIP_ERRORS
from .safety import safe_name

RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201

_MAX_ARSC_BYTES = 48 * 1024 * 1024
_MAX_ARSC_STRINGS = 300_000
_MAX_ARSC_KEYS = 150_000
_MAX_ARSC_TEXT_BYTES = 24 * 1024 * 1024

_ARSC_SDK_PREFIXES: List[Tuple[Tuple[str, ...], str]] = [
    (("umeng_socialize_",), "com.umeng.share"),
    (("umeng_push_", "upush_notification"), "com.umeng.push"),
    (("umeng_common_", "umeng_comm_", "umeng_xp_"), "com.umeng"),
    (("rc_conversation", "rc_message", "rc_ext_", "rc_cs_", "rc_voip_", "rc_notification"), "io.rong"),
    (("ease_row_", "ease_chat_", "ease_widget_", "easemob_"), "com.hyphenate"),
    (("jpush_interstitial", "jpush_webview", "jpush_notification"), "cn.jpush"),
    (("tt_splash_", "tt_reward_", "tt_full_video", "tt_playable_", "tt_ad_logo"), "com.bytedance.openadsdk"),
    (("ksad_splash_", "ksad_reward_", "ksad_video_", "ksad_shake_"), "com.kwad"),
    (("gdt_ic_", "gdt_splash_"), "com.qq.e"),
    (("beizi_ad_", "beizi_twist_", "beizi_shake_"), "com.beizi.ad"),
    (("anythink_myoffer_", "anythink_splash_"), "topon"),
    (("sigmob_splash_", "sigmob_video_"), "com.sigmob"),
    (("sobot_chat_", "sobot_tv_", "sobot_btn_"), "com.sobot"),
    (("ysf_message_", "ysf_evaluation_", "ysf_nim_"), "com.qiyukf"),
    (("mq_chat_", "meiqia_"), "com.meiqia"),
    (("wbcf_face_", "wbcf_verify_", "wbcf_protocol"), "com.tencent.wbcloud"),
    (("zoloz_", "zface_", "zim_loading"), "com.dtf.face"),
    (("meglive_face_",), "com.megvii"),
    (("scankit_",), "com.huawei.hms.scankit"),
    (("hms_bindfaildlg", "upsdk_ota_"), "com.huawei.hms"),
    (("agentweb_",), "com.just.agentweb"),
]

_ARSC_SHAKE_PREFIXES = (
    "ksad_shake_",
    "tt_splash_shake",
    "tt_shake_",
    "beizi_shake_",
    "beizi_twist_",
    "gdt_shake_",
    "anythink_shake_",
)

_METADATA_SDK_EXACT: Dict[str, str] = {
    "umeng_appkey": "com.umeng",
    "umeng_message_secret": "com.umeng.push",
    "easemob_appkey": "com.hyphenate",
    "rong_cloud_app_key": "io.rong",
    "appkey_dengta": "com.tencent.beacon",
    "bugly_appid": "com.tencent.bugly",
    "qbsdkappkey": "com.tencent.smtt",
    "tencentmapsdk": "com.tencent.map",
    "tinker_version": "com.tencent.tinker",
    "tinker_id": "com.tencent.tinker",
    "com.amap.api.v2.apikey": "com.amap.api",
    "com.baidu.lbsapi.api_key": "com.baidu.map",
    "baidumobad_stat_id": "com.baidu.mobstat",
    "com.baidu.speech.app_id": "com.baidu.speech",
    "jpush_appkey": "cn.jpush",
    "push_appid": "com.igexin",
    "getui_appid": "com.igexin",
    "com.huawei.hms.client.appid": "com.huawei.hms",
    "huawei_module_scankit_local": "com.huawei.hms.scankit",
    "com.vivo.push.api_key": "com.vivo.push",
    "com.hihonor.push.app_id": "com.hihonor.push",
    "com.xiaomi.mipush.sdk.appid": "com.xiaomi.push",
    "com.meizu.cloud.pushsdk.appid": "com.meizu.push",
    "com.coloros.mcssdk.appkey": "com.coloros.mcs",
    "com.oppo.push.apikey": "com.coloros.mcs",
    "com.aliyun.alivc_license.licensekey": "com.alibaba.livecloud",
    "com.sensorsdata.analytics.android.mainprocessname": "com.sensorsdata",
    "growingio_project_id": "com.growingio",
    "com.google.android.geo.api_key": "com.google.maps",
    "com.google.firebase.messaging.default_notification_icon": "com.google.firebase",
    "com.google.android.gms.ads.application_id": "com.google.ads",
}

_REAL_APP_KEYS = frozenset({
    "agent.application",
    "real_application",
    "real_app_name",
    "sec_application_name",
    "stub_application",
    "ori_application",
})

_ASSET_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".bmp", ".ico",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".aac", ".m4a", ".avi", ".mov",
    ".ttf", ".otf", ".woff", ".woff2",
    ".json", ".html", ".htm", ".js", ".css", ".xml", ".txt", ".md", ".ini",
    ".properties", ".pem", ".cer", ".crt", ".der", ".so", ".dex",
)

_PACKER_STUB_SO_PREFIXES = (
    "libjiagu", "libjg", "libdexhelper", "libsecexe", "libsecmain",
    "libshell", "libexec", "libbaiduprotect", "libnesec", "libmobisec",
    "libprotectclass", "libdexvmp", "libnmvmp", "libddog", "libfdog",
    "libegis", "libnsaferonly", "libkwscmm", "libkwslinker", "libvirbox",
    "libitsec", "libnqshield",
)

_ENGINE_SO_NAMES = frozenset({
    "libflutter.so", "libijkffmpeg.so", "libffmpeg.so", "libwebviewchromium.so",
    "libmonochrome.so", "libunity.so", "libil2cpp.so", "libue4.so",
})

_MAX_HIDDEN_DEX_CANDIDATES = 24
_MAX_HIDDEN_DEX_ENTRY = 16 * 1024 * 1024
_MAX_HIDDEN_DEX_TOTAL = 32 * 1024 * 1024
_MAX_NATIVE_SO_ENTRY = 10 * 1024 * 1024
_MAX_NATIVE_SO_TOTAL = 24 * 1024 * 1024


def parse_arsc_bytes(
    buf: bytes,
    want_res_ids: Optional[Set[int]] = None,
    policy_acc: Any = None,
) -> Dict[str, Any]:
    """解析 Android resources.arsc 二进制资源表（纯 stdlib，有界预算）。"""
    empty: Dict[str, Any] = {
        "stringCount": 0,
        "resolvedIds": {},
        "arscSdkIds": [],
        "arscShakeHints": False,
        "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }
    if not isinstance(buf, (bytes, bytearray)) or len(buf) < 12 or len(buf) > _MAX_ARSC_BYTES:
        return empty
    raw = bytes(buf)
    ctype0, hsize0, total0 = struct.unpack_from("<HHI", raw, 0)
    if ctype0 != RES_TABLE_TYPE or hsize0 < 12:
        return empty
    total = min(len(raw), total0) if total0 >= hsize0 else len(raw)

    want_by_pt: Dict[Tuple[int, int], Set[int]] = {}
    for rid in (want_res_ids or ()):
        if isinstance(rid, int) and rid > 0:
            want_by_pt.setdefault(((rid >> 24) & 0xFF, (rid >> 16) & 0xFF), set()).add(rid & 0xFFFF)

    gpool: Optional[_StringPool] = None
    resolved: Dict[int, str] = {}
    ref_aliases: Dict[int, int] = {}
    arsc_sdk_ids: Set[str] = set()
    arsc_shake = False
    umeng_hits = 0
    ep_parts: List[Dict[str, Any]] = []
    str_count = 0

    def _has_cjk(s: str) -> bool:
        return any("\u4e00" <= ch <= "\u9fff" for ch in s)

    def _store_resolved(rid: int, val: str) -> None:
        prev = resolved.get(rid)
        if prev is None:
            resolved[rid] = val
            return
        if not prev.startswith("res/") and prev.isascii() and _has_cjk(val):
            resolved[rid] = val

    off = hsize0
    while off + 8 <= total:
        ctype, chsize, csize = struct.unpack_from("<HHI", raw, off)
        if chsize < 8 or csize < chsize or off + csize > total:
            break
        if ctype == RES_STRING_POOL_TYPE and gpool is None:
            try:
                gpool = _StringPool(raw, off)
                str_count = gpool.count
                limit = min(gpool.count, _MAX_ARSC_STRINGS)
                batch: List[str] = []
                batch_bytes = 0
                text_budget = _MAX_ARSC_TEXT_BYTES
                for idx in range(limit):
                    s = gpool.get(idx)
                    if not s:
                        continue
                    b_len = len(s)
                    if b_len > text_budget:
                        break
                    text_budget -= b_len
                    batch.append(s)
                    batch_bytes += b_len + 1
                    if batch_bytes >= 262_144:
                        chunk_b = "\n".join(batch).encode("utf-8", "ignore")
                        if policy_acc is not None:
                            policy_acc.feed(chunk_b)
                        if b"http" in chunk_b:
                            ep_c = endpoints_mod.extract_endpoints([chunk_b])
                            if ep_c.get("urls") or ep_c.get("domains"):
                                ep_parts.append(ep_c)
                        batch.clear()
                        batch_bytes = 0
                if batch:
                    chunk_b = "\n".join(batch).encode("utf-8", "ignore")
                    if policy_acc is not None:
                        policy_acc.feed(chunk_b)
                    if b"http" in chunk_b:
                        ep_c = endpoints_mod.extract_endpoints([chunk_b])
                        if ep_c.get("urls") or ep_c.get("domains"):
                            ep_parts.append(ep_c)
                if policy_acc is not None:
                    policy_acc.flush()
            except (AxmlError, struct.error, IndexError):
                pass
        elif ctype == RES_TABLE_PACKAGE_TYPE and chsize >= 284 and gpool is not None:
            pkg_id = struct.unpack_from("<I", raw, off + 8)[0]
            key_strings_off = struct.unpack_from("<I", raw, off + 276)[0]
            type_id_off = struct.unpack_from("<I", raw, off + 284)[0] if chsize >= 288 else 0
            pend = off + csize

            if key_strings_off and off + key_strings_off + 28 <= pend:
                try:
                    kpool = _StringPool(raw, off + key_strings_off)
                    k_limit = min(kpool.count, _MAX_ARSC_KEYS)
                    for ki in range(k_limit):
                        k = kpool.get(ki)
                        if not k:
                            continue
                        kl = k.lower()
                        if kl.startswith("umeng_"):
                            umeng_hits += 1
                        if not arsc_shake and kl.startswith(_ARSC_SHAKE_PREFIXES):
                            arsc_shake = True
                        for pfxs, sid in _ARSC_SDK_PREFIXES:
                            if sid not in arsc_sdk_ids and kl.startswith(pfxs):
                                arsc_sdk_ids.add(sid)
                except (AxmlError, struct.error, IndexError):
                    pass

            if want_by_pt:
                poff = off + chsize
                while poff + 8 <= pend:
                    t_type, t_hsize, t_size = struct.unpack_from("<HHI", raw, poff)
                    if t_hsize < 8 or t_size < t_hsize or poff + t_size > pend:
                        break
                    if t_type == RES_TABLE_TYPE_TYPE and t_hsize >= 20:
                        raw_tid = raw[poff + 8]
                        tid = (raw_tid + type_id_off) if raw_tid else 0
                        want_entries = want_by_pt.get((pkg_id, tid))
                        if want_entries:
                            t_flags = raw[poff + 9]
                            ecount, estart = struct.unpack_from("<II", raw, poff + 12)
                            arr_off = poff + t_hsize
                            tend = poff + t_size
                            for eidx in want_entries:
                                rid = (pkg_id << 24) | (tid << 16) | eidx
                                prev_val = resolved.get(rid)
                                if prev_val is not None and (prev_val.startswith("res/") or not prev_val.isascii()):
                                    continue
                                e_rel: Optional[int] = None
                                if t_flags & 0x01:  # FLAG_SPARSE
                                    n_pairs = min(ecount, max(0, (tend - arr_off) // 4))
                                    for si in range(n_pairs):
                                        s_idx, s_off16 = struct.unpack_from("<HH", raw, arr_off + si * 4)
                                        if s_idx == eidx:
                                            e_rel = s_off16 * 4
                                            break
                                elif t_flags & 0x02:  # FLAG_OFFSET16
                                    if eidx < ecount and arr_off + (eidx + 1) * 2 <= tend:
                                        v16 = struct.unpack_from("<H", raw, arr_off + eidx * 2)[0]
                                        if v16 != 0xFFFF:
                                            e_rel = v16 * 4
                                else:
                                    if eidx < ecount and arr_off + (eidx + 1) * 4 <= tend:
                                        v32 = struct.unpack_from("<I", raw, arr_off + eidx * 4)[0]
                                        if v32 != 0xFFFFFFFF:
                                            e_rel = v32
                                if e_rel is None:
                                    continue
                                epos = poff + estart + e_rel
                                if epos < poff or epos + 8 > tend:
                                    continue
                                e_sz, e_flags = struct.unpack_from("<HH", raw, epos)
                                if e_flags & 0x0008:  # AAPT2 FLAG_COMPACT (0x0008; 0x0004 is FLAG_WEAK)
                                    dtype = (e_flags >> 8) & 0xFF
                                    dval = struct.unpack_from("<I", raw, epos + 4)[0]
                                    if dtype == 0x03:
                                        val = gpool.get(dval)
                                        if val:
                                            _store_resolved(rid, val)
                                    elif dtype == 0x01 and dval and dval != rid and rid not in ref_aliases:
                                        ref_aliases[rid] = dval
                                elif not (e_flags & 0x0001):  # not FLAG_COMPLEX
                                    vpos = epos + e_sz
                                    if vpos + 8 <= tend:
                                        dtype = raw[vpos + 3]
                                        dval = struct.unpack_from("<I", raw, vpos + 4)[0]
                                        if dtype == 0x03:
                                            val = gpool.get(dval)
                                            if val:
                                                _store_resolved(rid, val)
                                        elif dtype == 0x01 and dval and dval != rid and rid not in ref_aliases:
                                            ref_aliases[rid] = dval
                    poff += t_size
        off += csize

    # 1 跳 TYPE_REFERENCE 别名解析（严格防环；若目标不在初始 want_res_ids 中则补扫一次）
    missing_targets = {
        dst_rid for src_rid, dst_rid in ref_aliases.items()
        if src_rid not in resolved and dst_rid not in resolved and dst_rid != src_rid and dst_rid > 0
    }
    if missing_targets and gpool is not None:
        m_by_pt: Dict[Tuple[int, int], Set[int]] = {}
        for rid in missing_targets:
            m_by_pt.setdefault(((rid >> 24) & 0xFF, (rid >> 16) & 0xFF), set()).add(rid & 0xFFFF)
        off2 = hsize0
        while off2 + 8 <= total:
            ctype2, chsize2, csize2 = struct.unpack_from("<HHI", raw, off2)
            if chsize2 < 8 or csize2 < chsize2 or off2 + csize2 > total:
                break
            if ctype2 == RES_TABLE_PACKAGE_TYPE and chsize2 >= 284:
                pkg_id2 = struct.unpack_from("<I", raw, off2 + 8)[0]
                type_id_off2 = struct.unpack_from("<I", raw, off2 + 284)[0] if chsize2 >= 288 else 0
                poff2 = off2 + chsize2
                pend2 = off2 + csize2
                while poff2 + 8 <= pend2:
                    t_type2, t_hsize2, t_size2 = struct.unpack_from("<HHI", raw, poff2)
                    if t_hsize2 < 8 or t_size2 < t_hsize2 or poff2 + t_size2 > pend2:
                        break
                    if t_type2 == RES_TABLE_TYPE_TYPE and t_hsize2 >= 20:
                        raw_tid2 = raw[poff2 + 8]
                        tid2 = (raw_tid2 + type_id_off2) if raw_tid2 else 0
                        w_ent2 = m_by_pt.get((pkg_id2, tid2))
                        if w_ent2:
                            t_flags2 = raw[poff2 + 9]
                            ecount2, estart2 = struct.unpack_from("<II", raw, poff2 + 12)
                            arr_off2 = poff2 + t_hsize2
                            tend2 = poff2 + t_size2
                            for eidx2 in w_ent2:
                                rid2 = (pkg_id2 << 24) | (tid2 << 16) | eidx2
                                prev2 = resolved.get(rid2)
                                if prev2 is not None and (prev2.startswith("res/") or not prev2.isascii()):
                                    continue
                                e_rel2: Optional[int] = None
                                if t_flags2 & 0x01:
                                    n_pairs2 = min(ecount2, max(0, (tend2 - arr_off2) // 4))
                                    for si2 in range(n_pairs2):
                                        s_idx2, s_off162 = struct.unpack_from("<HH", raw, arr_off2 + si2 * 4)
                                        if s_idx2 == eidx2:
                                            e_rel2 = s_off162 * 4
                                            break
                                elif t_flags2 & 0x02:
                                    if eidx2 < ecount2 and arr_off2 + (eidx2 + 1) * 2 <= tend2:
                                        v162 = struct.unpack_from("<H", raw, arr_off2 + eidx2 * 2)[0]
                                        if v162 != 0xFFFF:
                                            e_rel2 = v162 * 4
                                else:
                                    if eidx2 < ecount2 and arr_off2 + (eidx2 + 1) * 4 <= tend2:
                                        v322 = struct.unpack_from("<I", raw, arr_off2 + eidx2 * 4)[0]
                                        if v322 != 0xFFFFFFFF:
                                            e_rel2 = v322
                                if e_rel2 is None:
                                    continue
                                epos2 = poff2 + estart2 + e_rel2
                                if epos2 < poff2 or epos2 + 8 > tend2:
                                    continue
                                e_sz2, e_flags2 = struct.unpack_from("<HH", raw, epos2)
                                if e_flags2 & 0x0008:
                                    dtype2 = (e_flags2 >> 8) & 0xFF
                                    dval2 = struct.unpack_from("<I", raw, epos2 + 4)[0]
                                    if dtype2 == 0x03:
                                        val2 = gpool.get(dval2)
                                        if val2:
                                            _store_resolved(rid2, val2)
                                elif not (e_flags2 & 0x0001):
                                    vpos2 = epos2 + e_sz2
                                    if vpos2 + 8 <= tend2:
                                        dtype2 = raw[vpos2 + 3]
                                        dval2 = struct.unpack_from("<I", raw, vpos2 + 4)[0]
                                        if dtype2 == 0x03:
                                            val2 = gpool.get(dval2)
                                            if val2:
                                                _store_resolved(rid2, val2)
                    poff2 += t_size2
            off2 += csize2

    for src_rid, dst_rid in ref_aliases.items():
        if src_rid not in resolved and dst_rid in resolved and dst_rid != src_rid:
            resolved[src_rid] = resolved[dst_rid]

    if umeng_hits >= 3:
        arsc_sdk_ids.add("com.umeng")

    merged_ep = endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {
        "urls": [], "httpsUrls": [], "httpUrls": [], "domains": [],
    }
    return {
        "stringCount": str_count,
        "resolvedIds": resolved,
        "arscSdkIds": sorted(arsc_sdk_ids),
        "arscShakeHints": arsc_shake,
        "endpoints": merged_ep,
    }


def pierce_manifest_metadata(meta_data: Dict[str, str]) -> Dict[str, Any]:
    """从 AndroidManifest.xml 的 <meta-data> 还原确定性 SDK 集成与原始 Application。"""
    sdk_ids: Set[str] = set()
    real_app = ""
    if not isinstance(meta_data, dict):
        return {"sdkIds": [], "realApplication": ""}
    for k, v in meta_data.items():
        if not isinstance(k, str):
            continue
        kl = k.strip().lower()
        sid = _METADATA_SDK_EXACT.get(kl)
        if sid:
            sdk_ids.add(sid)
        if not real_app and kl in _REAL_APP_KEYS and isinstance(v, str):
            cand = v.strip()
            if cand and "." in cand and not cand.startswith("@0x"):
                real_app = cand
    return {
        "sdkIds": sorted(sdk_ids),
        "realApplication": real_app,
    }


def _scan_raw_dex_into_counts(raw: bytes, dex_counts: Dict[str, int]) -> None:
    part: Dict[str, int] = {}
    for m in _TYPE_DESC.finditer(raw):
        _record_match(m, part, 2, False, max_seg_len=5)
    for k, v in part.items():
        dex_counts[k] = dex_counts.get(k, 0) + v


def _pick_single_abi_so_infos(safe_infos: List[zipfile.ZipInfo], primary_libapp: str) -> List[zipfile.ZipInfo]:
    """按 .so 基名去重，优先保留 arm64-v8a / armeabi-v7a 单一 ABI 切片并过滤壳/引擎大库。"""
    def _abi_rank(path: str) -> int:
        if path.startswith("lib/arm64-v8a/"):
            return 0
        if path.startswith("lib/armeabi-v7a/"):
            return 1
        if path.startswith("lib/armeabi/"):
            return 2
        if path.startswith("lib/x86_64/"):
            return 3
        return 4

    chosen: Dict[str, Tuple[int, zipfile.ZipInfo]] = {}
    for info in safe_infos:
        fn = info.filename
        if not fn.startswith("lib/") or not fn.lower().endswith(".so"):
            continue
        if primary_libapp and fn == primary_libapp:
            continue
        if info.file_size <= 0 or info.file_size > _MAX_NATIVE_SO_ENTRY:
            continue
        base = fn.rsplit("/", 1)[-1].lower()
        if base in _ENGINE_SO_NAMES or base.startswith(_PACKER_STUB_SO_PREFIXES):
            continue
        rk = _abi_rank(fn)
        prev = chosen.get(base)
        if prev is None or rk < prev[0]:
            chosen[base] = (rk, info)
    return [pair[1] for pair in sorted(chosen.values(), key=lambda x: (x[0], x[1].filename))]


def pierce_disguised_dex_and_native(
    zf: zipfile.ZipFile,
    safe_infos: List[zipfile.ZipInfo],
    *,
    is_packed: bool,
    primary_libapp: str,
    api_acc: Any,
    dex_counts: Dict[str, int],
    analyze_dex_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    dg_results: Optional[List[Tuple[str, Dict[str, Any]]]] = None,
    app_cls: str = "",
    prov_cls: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """探测 assets/ 伪装与嵌套 DEX，以及加固/VMP 场景下的原生 JNI .so 切片。"""
    hidden_dex: List[str] = []
    api_scanned_extra: List[str] = []
    jni_counts: Dict[str, int] = {}
    ep_parts: List[Dict[str, Any]] = []
    native_domains: Set[str] = set()

    # A) 伪装 DEX 与嵌套 .jar/.apk/.zip 插件 DEX 探测
    asset_cands = [
        i for i in safe_infos
        if i.filename.startswith("assets/")
        and not i.filename.endswith("/")
        and 0 < i.file_size <= _MAX_HIDDEN_DEX_ENTRY
        and not i.filename.lower().endswith(_ASSET_SKIP_SUFFIXES)
    ]
    hidden_budget = _MAX_HIDDEN_DEX_TOTAL
    inspected = 0
    for info in asset_cands:
        if inspected >= _MAX_HIDDEN_DEX_CANDIDATES or hidden_budget <= 0:
            break
        cap = min(_MAX_HIDDEN_DEX_ENTRY, hidden_budget)
        if cap <= 4 or info.file_size > cap:
            continue
        inspected += 1
        try:
            with zf.open(info) as fh:
                head = fh.read(4)
                if head == b"dex\n":
                    rest = fh.read(cap - 4 + 1)
                    raw = head + rest
                    if len(raw) > cap or len(raw) < 0x70:
                        continue
                    hidden_budget -= len(raw)
                    hidden_dex.append(info.filename)
                    if api_acc is not None:
                        api_acc.feed(raw)
                        api_acc.flush()
                        api_scanned_extra.append(info.filename)
                    _scan_raw_dex_into_counts(raw, dex_counts)
                    if analyze_dex_fn is not None and dg_results is not None:
                        try:
                            dg_results.append((
                                info.filename,
                                analyze_dex_fn(
                                    raw,
                                    dex_name=info.filename,
                                    app_class=app_cls,
                                    provider_classes=prov_cls,
                                ),
                            ))
                        except Exception:
                            pass
                elif head == b"PK\x03\x04":
                    rest = fh.read(cap - 4 + 1)
                    raw_zip = head + rest
                    if len(raw_zip) > cap:
                        continue
                    try:
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", UserWarning)
                            with zipfile.ZipFile(io.BytesIO(raw_zip)) as inner_zf:
                                for inner in inner_zf.infolist():
                                    inner_cap = min(_MAX_HIDDEN_DEX_ENTRY, hidden_budget)
                                    if (
                                        inner_cap < 0x70
                                        or not safe_name(inner.filename)
                                        or not inner.filename.lower().endswith(".dex")
                                        or inner.file_size <= 0
                                        or inner.file_size > inner_cap
                                    ):
                                        continue
                                    with inner_zf.open(inner) as ifh:
                                        idraw = ifh.read(inner_cap + 1)
                                    if len(idraw) > inner_cap or len(idraw) < 0x70 or idraw[:4] != b"dex\n":
                                        continue
                                    hidden_budget -= len(idraw)
                                    label = f"{info.filename}!{inner.filename}"
                                    hidden_dex.append(label)
                                    if api_acc is not None:
                                        api_acc.feed(idraw)
                                        api_acc.flush()
                                        api_scanned_extra.append(label)
                                    _scan_raw_dex_into_counts(idraw, dex_counts)
                                    if analyze_dex_fn is not None and dg_results is not None:
                                        try:
                                            dg_results.append((
                                                label,
                                                analyze_dex_fn(
                                                    idraw,
                                                    dex_name=label,
                                                    app_class=app_cls,
                                                    provider_classes=prov_cls,
                                                ),
                                            ))
                                        except Exception:
                                            pass
                    except ZIP_ERRORS:
                        continue
        except ZIP_ERRORS:
            continue

    # B) 加固/VMP 包原生 JNI .so 破壳扫描（单 ABI 切片、有界预算）
    if is_packed:
        so_budget = _MAX_NATIVE_SO_TOTAL
        for info in _pick_single_abi_so_infos(safe_infos, primary_libapp):
            if so_budget <= 0:
                break
            try:
                with zf.open(info) as fh:
                    raw = fh.read(min(_MAX_NATIVE_SO_ENTRY, so_budget))
            except ZIP_ERRORS:
                continue
            if not raw:
                continue
            so_budget -= len(raw)
            if api_acc is not None:
                api_acc.feed(raw)
                api_acc.flush()
                api_scanned_extra.append(info.filename)
            ep_s = endpoints_mod.extract_endpoints([raw])
            if ep_s.get("urls") or ep_s.get("domains"):
                ep_parts.append(ep_s)
                native_domains.update(ep_s.get("domains") or [])
            part: Dict[str, int] = {}
            for m in _TYPE_DESC.finditer(raw):
                _record_match(m, part, 2, False, max_seg_len=5)
            for k, v in part.items():
                jni_counts[k] = jni_counts.get(k, 0) + v
                dex_counts[k] = dex_counts.get(k, 0) + v

    jni_pkgs = [
        k.replace("/", ".")
        for k, _ in sorted(jni_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:400]
    ]
    merged_ep = endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {
        "urls": [], "httpsUrls": [], "httpUrls": [], "domains": [],
    }
    return {
        "hiddenDex": hidden_dex[:20],
        "apiScanned": api_scanned_extra[:80],
        "jniPackages": jni_pkgs,
        "nativeDomainsCount": len(native_domains),
        "endpoints": merged_ep,
    }


__all__ = [
    "parse_arsc_bytes",
    "pierce_manifest_metadata",
    "pierce_disguised_dex_and_native",
]
