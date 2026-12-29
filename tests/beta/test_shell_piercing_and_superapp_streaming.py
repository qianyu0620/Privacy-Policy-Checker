# -*- coding: utf-8 -*-
"""v2.5 静态破壳四通道、超大包磁盘流式读取、Multi-DEX 排序与 O(1) SDK 索引回归测试。

说明：全部样本均为合成最小二进制载荷，不包含任何真实应用信息或本地路径。
"""
from __future__ import annotations

import hashlib
import io
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from beta_package_analysis import api, axml, dex, dex_graph, features, judge, pierce


# ---------------------------------------------------------------------------
# 合成二进制辅助构造函数（AXML / resources.arsc / DEX）
# ---------------------------------------------------------------------------

def _pack_string_pool(strings: list[str], *, utf8: bool = True) -> bytes:
    encoded: list[bytes] = []
    offsets: list[int] = []
    cur = 0
    for s in strings:
        offsets.append(cur)
        if utf8:
            b = s.encode("utf-8")
            hdr = bytes([len(s) if len(s) < 128 else 0])
            if len(s) >= 128:
                hdr = bytes([((len(s) >> 8) & 0x7F) | 0x80, len(s) & 0xFF])
            if len(b) >= 128:
                ln_b = bytes([((len(b) >> 8) & 0x7F) | 0x80, len(b) & 0xFF])
            else:
                ln_b = bytes([len(b)])
            item = hdr + ln_b + b + b"\x00"
        else:
            b = s.encode("utf-16-le")
            n = len(s)
            if n >= 0x8000:
                ln_b = struct.pack("<HH", ((n >> 16) & 0x7FFF) | 0x8000, n & 0xFFFF)
            else:
                ln_b = struct.pack("<H", n)
            item = ln_b + b + b"\x00\x00"
        encoded.append(item)
        cur += len(item)
    blob = b"".join(encoded)
    while len(blob) % 4:
        blob += b"\x00"
    hsize = 28
    strings_start = hsize + len(offsets) * 4
    total_size = strings_start + len(blob)
    flags = 0x100 if utf8 else 0
    hdr_bytes = struct.pack("<HHIIIIII", 0x0001, hsize, total_size, len(strings), 0, flags, strings_start, 0)
    idx_bytes = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
    return hdr_bytes + idx_bytes + blob


def _build_arsc(
    global_strings: list[str],
    key_strings: list[str],
    entries: dict[int, tuple[int, str]],
    *,
    pkg_id: int = 0x7F,
    utf8: bool = True,
    mode: str = "standard",  # standard | offset16 | sparse | compact
) -> bytes:
    """构建最小合法的 Android resources.arsc。

    entries: {res_id: (key_idx, global_str_value)}；要求同一个 tid 下构造 ResTable_type。
    """
    gpool = _pack_string_pool(global_strings, utf8=utf8)
    g_index = {s: i for i, s in enumerate(global_strings)}
    tpool = _pack_string_pool(["attr", "xml", "string"], utf8=utf8)
    kpool = _pack_string_pool(key_strings, utf8=utf8)

    by_tid: dict[int, dict[int, tuple[int, str]]] = {}
    for rid, val in entries.items():
        tid = (rid >> 16) & 0xFF
        eidx = rid & 0xFFFF
        by_tid.setdefault(tid, {})[eidx] = val

    type_chunks: list[bytes] = []
    for tid, emap in sorted(by_tid.items()):
        max_idx = max(emap.keys())
        ecount = (max_idx + 1) if mode != "sparse" else len(emap)
        body_parts: list[bytes] = []
        rel_offsets: list[tuple[int, int]] = []
        cur = 0
        if mode == "sparse":
            for eidx, (kidx, sval) in sorted(emap.items()):
                sidx = g_index[sval]
                entry = struct.pack("<HHI", 8, 0, kidx) + struct.pack("<HBB I", 8, 0, 0x03, sidx)
                rel_offsets.append((eidx, cur))
                body_parts.append(entry)
                cur += len(entry)
            arr = b"".join(struct.pack("<HH", ei, ro // 4) for ei, ro in rel_offsets)
            t_flags = 0x01
        else:
            dense = []
            for eidx in range(ecount):
                if eidx not in emap:
                    dense.append(0xFFFF if mode == "offset16" else 0xFFFFFFFF)
                    continue
                kidx, sval = emap[eidx]
                sidx = g_index[sval]
                dense.append(cur // 4 if mode == "offset16" else cur)
                if mode == "compact":
                    # AAPT2 FLAG_COMPACT (0x0004): keyIdx(u16) | flags(0x0004 | (TYPE_STRING << 8)) | valueData(u32)
                    entry = struct.pack("<HHI", kidx, 0x0004 | (0x03 << 8), sidx)
                else:
                    entry = struct.pack("<HHI", 8, 0, kidx) + struct.pack("<HBBI", 8, 0, 0x03, sidx)
                body_parts.append(entry)
                cur += len(entry)
            arr = struct.pack(f"<{ecount}H" if mode == "offset16" else f"<{ecount}I", *dense)
            t_flags = 0x02 if mode == "offset16" else 0x00

        t_hsize = 20
        estart = t_hsize + len(arr)
        body = b"".join(body_parts)
        t_size = estart + len(body)
        t_hdr = struct.pack("<HHIBBBBI I", 0x0201, t_hsize, t_size, tid, t_flags, 0, 0, ecount, estart)
        # Note: config skipped in minimal header (t_hsize=20); struct above packs 20 bytes cleanly
        type_chunks.append(t_hdr + arr + body)

    pkg_hsize = 288
    type_strings_off = pkg_hsize
    key_strings_off = type_strings_off + len(tpool)
    pkg_name = "com.demo.superapp".encode("utf-16-le").ljust(256, b"\x00")
    pkg_body = tpool + kpool + b"".join(type_chunks)
    pkg_size = pkg_hsize + len(pkg_body)
    pkg_hdr = (
        struct.pack("<HHI I", 0x0200, pkg_hsize, pkg_size, pkg_id)
        + pkg_name
        + struct.pack("<IIIII", type_strings_off, 0, key_strings_off, 0, 0)
    )
    table_body = gpool + pkg_hdr + pkg_body
    return struct.pack("<HHI I", 0x0002, 12, 12 + len(table_body), 1) + table_body


def _build_axml_with_meta(
    pkg_name: str,
    app_name: str,
    *,
    nsc_res_id: int = 0,
    label_res_id: int = 0,
    meta_data: dict[str, str] | None = None,
    permissions: list[str] | None = None,
) -> bytes:
    ns = axml.ANDROID_NS
    strings = [ns, "manifest", "package", "application", "name", "networkSecurityConfig", "label", "meta-data", "value", "uses-permission"]
    res_map = [0, 0, 0, 0, 0x01010003, 0x01010527, 0x01010001, 0, 0x01010024, 0]

    def _sidx(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    chunks: list[bytes] = []

    def _start_elem(tag: str, attrs: list[tuple[str, str, int, int, int]]) -> None:
        # attrs: (ns_str, attr_name, raw_str_or_empty, vtype, vdata)
        ext_hdr = struct.pack("<IIHHHHHH", 0xFFFFFFFF, _sidx(tag), 20, 20, len(attrs), 0, 0, 0)
        ab = bytearray()
        for ans, aname, araw, vt, vd in attrs:
            ab += struct.pack(
                "<IIIHBBI",
                0xFFFFFFFF if not ans else _sidx(ans),
                _sidx(aname),
                0xFFFFFFFF if not araw else _sidx(araw),
                8, 0, vt, vd,
            )
        csize = 16 + len(ext_hdr) + len(ab)
        chunks.append(struct.pack("<HHI II", axml.RES_XML_START_ELEMENT, 16, csize, 1, 0xFFFFFFFF) + ext_hdr + bytes(ab))

    def _end_elem(tag: str) -> None:
        chunks.append(struct.pack("<HHI IIII", axml.RES_XML_END_ELEMENT, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, _sidx(tag)))

    _start_elem("manifest", [("", "package", pkg_name, axml.TYPE_STRING, _sidx(pkg_name))])
    for p in (permissions or []):
        _start_elem("uses-permission", [(ns, "name", p, axml.TYPE_STRING, _sidx(p))])
        _end_elem("uses-permission")
    app_attrs = [(ns, "name", app_name, axml.TYPE_STRING, _sidx(app_name))]
    if nsc_res_id:
        app_attrs.append((ns, "networkSecurityConfig", "", axml.TYPE_REFERENCE, nsc_res_id))
    if label_res_id:
        app_attrs.append((ns, "label", "", axml.TYPE_REFERENCE, label_res_id))
    _start_elem("application", app_attrs)
    for mk, mv in (meta_data or {}).items():
        if isinstance(mv, str) and mv.startswith("@0x"):
            _start_elem("meta-data", [
                (ns, "name", mk, axml.TYPE_STRING, _sidx(mk)),
                (ns, "value", "", axml.TYPE_REFERENCE, int(mv[1:], 16)),
            ])
        else:
            _start_elem("meta-data", [
                (ns, "name", mk, axml.TYPE_STRING, _sidx(mk)),
                (ns, "value", mv, axml.TYPE_STRING, _sidx(mv)),
            ])
        _end_elem("meta-data")
    _end_elem("application")
    _end_elem("manifest")

    sp = _pack_string_pool(strings, utf8=True)
    rm = struct.pack("<HHI", axml.RES_XML_RESOURCE_MAP, 8, 8 + len(res_map) * 4) + struct.pack(f"<{len(res_map)}I", *res_map)
    body = sp + rm + b"".join(chunks)
    return struct.pack("<HHI", axml.RES_XML_TYPE, 8, 8 + len(body)) + body


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _build_dex_with_methods(classes: list[dict]) -> bytes:
    strings_set: set[str] = {"V"}
    types_set: set[str] = set()
    methods_set: set[tuple[str, str]] = set()
    for c in classes:
        types_set.add(c["name"])
        sup = c.get("super", "Ljava/lang/Object;")
        types_set.add(sup)
        for m in c.get("methods", []):
            strings_set.add(m["name"])
            methods_set.add((c["name"], m["name"]))
            for tc, tm in m.get("invokes", []):
                types_set.add(tc)
                strings_set.add(tm)
                methods_set.add((tc, tm))
    strings_set.update(types_set)
    strings = sorted(strings_set)
    s_idx = {s: i for i, s in enumerate(strings)}
    types = sorted(types_set)
    t_idx = {t: i for i, t in enumerate(types)}
    protos = [("V",)]
    methods = sorted(methods_set, key=lambda pair: (t_idx[pair[0]], s_idx[pair[1]]))
    m_idx = {p: i for i, p in enumerate(methods)}

    header_sz = 0x70
    str_ids_off = header_sz
    type_ids_off = str_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    method_ids_off = proto_ids_off + len(protos) * 12
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + len(classes) * 32

    data = bytearray()

    def _align4() -> None:
        while (data_off + len(data)) % 4:
            data.append(0)

    str_data_offs = []
    for s in strings:
        str_data_offs.append(data_off + len(data))
        raw = s.encode("utf-8")
        data += _uleb128(len(s)) + raw + b"\x00"

    code_offs: dict[tuple[str, str], int] = {}
    for c in classes:
        for m in c.get("methods", []):
            _align4()
            code_offs[(c["name"], m["name"])] = data_off + len(data)
            insns = bytearray()
            for tc, tm in m.get("invokes", []):
                insns += struct.pack("<HHH", 0x0071, m_idx[(tc, tm)], 0)
            insns += struct.pack("<H", 0x000E)
            data += struct.pack("<HHHHII", 2, 0, 0, 0, 0, len(insns) // 2) + insns

    class_data_offs = []
    for c in classes:
        class_data_offs.append(data_off + len(data))
        ms = sorted(c.get("methods", []), key=lambda x: m_idx[(c["name"], x["name"])])
        data += _uleb128(0) + _uleb128(0) + _uleb128(len(ms)) + _uleb128(0)
        prev = 0
        for m in ms:
            mid = m_idx[(c["name"], m["name"])]
            data += _uleb128(mid - prev) + _uleb128(1) + _uleb128(code_offs[(c["name"], m["name"])])
            prev = mid

    total = data_off + len(data)
    buf = bytearray(total)
    struct.pack_into("<8sI20sIII", buf, 0, b"dex\n035\x00", 0, b"\x00" * 20, total, header_sz, 0x12345678)
    struct.pack_into("<II", buf, 0x38, len(strings), str_ids_off)
    struct.pack_into("<II", buf, 0x40, len(types), type_ids_off)
    struct.pack_into("<II", buf, 0x48, len(protos), proto_ids_off)
    struct.pack_into("<II", buf, 0x58, len(methods), method_ids_off)
    struct.pack_into("<II", buf, 0x60, len(classes), class_defs_off)
    struct.pack_into("<II", buf, 0x68, len(data), data_off)

    for i, off in enumerate(str_data_offs):
        struct.pack_into("<I", buf, str_ids_off + i * 4, off)
    for i, t in enumerate(types):
        struct.pack_into("<I", buf, type_ids_off + i * 4, s_idx[t])
    struct.pack_into("<III", buf, proto_ids_off, s_idx["V"], t_idx["V"] if "V" in t_idx else 0, 0)
    for i, (tc, tm) in enumerate(methods):
        struct.pack_into("<HHI", buf, method_ids_off + i * 8, t_idx[tc], 0, s_idx[tm])
    for i, c in enumerate(classes):
        struct.pack_into(
            "<IIIIIIII", buf, class_defs_off + i * 32,
            t_idx[c["name"]], 1, t_idx[c.get("super", "Ljava/lang/Object;")],
            0, 0xFFFFFFFF, 0, class_data_offs[i], 0,
        )
    buf[data_off:] = data
    struct.pack_into("<20s", buf, 12, hashlib.sha1(buf[32:]).digest())
    struct.pack_into("<I", buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    return bytes(buf)


# ---------------------------------------------------------------------------
# 测试用例
# ---------------------------------------------------------------------------

class ShellPiercingAndSuperappStreamingTests(unittest.TestCase):
    def test_parse_file_streams_zip_without_full_read_bytes(self):
        axml_bytes = _build_axml_with_meta("com.demo.stream", "com.demo.stream.App")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "demo.apk"
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml_bytes)
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 120)
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("must stream zip from disk")):
                res = api.parse_file(p)
            self.assertEqual(res["format"], "apk")
            self.assertEqual(res["manifest"]["package"], "com.demo.stream")

    def test_arsc_piercing_all_encodings_and_exact_nsc_resolution(self):
        for mode in ("standard", "offset16", "sparse", "compact"):
            arsc = _build_arsc(
                global_strings=[
                    "res/xml/k.xml",
                    "隐私政策",
                    "https://privacy.demo.example/policy.html",
                    "演示超级应用",
                ],
                key_strings=["nsc_main", "app_title", "umeng_socialize_wx", "rc_conversation_list", "ksad_shake_tip"],
                entries={
                    0x7F17000A: (0, "res/xml/k.xml"),
                    0x7F120001: (1, "演示超级应用"),
                },
                utf8=(mode != "offset16"),
                mode=mode,
            )
            parsed = pierce.parse_arsc_bytes(arsc, want_res_ids={0x7F17000A, 0x7F120001})
            self.assertEqual(parsed["resolvedIds"].get(0x7F17000A), "res/xml/k.xml", mode)
            self.assertEqual(parsed["resolvedIds"].get(0x7F120001), "演示超级应用", mode)
            self.assertIn("com.umeng.share", parsed["arscSdkIds"], mode)
            self.assertIn("io.rong", parsed["arscSdkIds"], mode)
            self.assertIn("com.kwad", parsed["arscSdkIds"], mode)
            self.assertTrue(parsed["arscShakeHints"], mode)
            self.assertIn("https://privacy.demo.example/policy.html", parsed["endpoints"]["urls"], mode)

    def test_packed_apk_full_four_channel_piercing(self):
        nsc_safe = b'<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>'
        nsc_unsafe = b'<network-security-config><base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>'
        arsc = _build_arsc(
            global_strings=[
                "res/xml/k.xml",
                "请阅读隐私政策",
                "https://privacy.demo.example/doc.html",
                "某加密演示应用",
                "key_demo_val",
            ],
            key_strings=["nsc_cfg", "app_label", "umeng_socialize_share", "rc_message_text", "ksad_shake_icon"],
            entries={
                0x7F17000A: (0, "res/xml/k.xml"),
                0x7F120001: (1, "某加密演示应用"),
                0x7F120002: (2, "key_demo_val"),
            },
        )
        manifest_bytes = _build_axml_with_meta(
            "com.demo.packed",
            "com.stub.StubApp",
            nsc_res_id=0x7F17000A,
            label_res_id=0x7F120001,
            meta_data={
                "UMENG_APPKEY": "demo123456",
                "EASEMOB_APPKEY": "demo#app",
                "com.amap.api.v2.apikey": "@0x7f120002",
                "agent.application": "com.demo.packed.RealApplication",
            },
        )
        hidden_dex = _build_dex_with_methods([
            {"name": "Lcom/demo/packed/Hidden;", "methods": [
                {"name": "run", "invokes": [("Landroid/telephony/TelephonyManager;", "getDeviceId")]},
            ]},
        ])
        inner_jar_buf = io.BytesIO()
        with zipfile.ZipFile(inner_jar_buf, "w") as izf:
            izf.writestr("classes.dex", hidden_dex)

        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest_bytes)
            zf.writestr("resources.arsc", arsc)
            # 故意把含 user 证书的 xml 放前面测试精确 @0x7f17000a 解析（不应误命中 a1.xml）
            zf.writestr("res/xml/a1.xml", nsc_unsafe)
            zf.writestr("res/xml/k.xml", nsc_safe)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 160)
            zf.writestr("lib/arm64-v8a/libjiagu_a64.so", b"\x7fELF" + b"\x00" * 32)
            zf.writestr("lib/arm64-v8a/libbizcore.so", b"\x7fELF\x00https://native-api.demo.example/v1\x00Lcom/tencent/bugly/CrashReport;\x00")
            zf.writestr("assets/payload.bin", hidden_dex)
            zf.writestr("assets/plugin.jar", inner_jar_buf.getvalue())

        res = api.parse_bytes(apk_buf.getvalue(), "packed-pierce.apk")
        self.assertEqual(res["manifest"]["label"], "某加密演示应用")
        self.assertEqual(res["manifest"]["metaData"]["com.amap.api.v2.apikey"], "key_demo_val")
        self.assertEqual(res["manifest"]["networkSecurityDetail"]["entry"], "res/xml/k.xml")
        self.assertFalse(res["manifest"]["networkSecurityDetail"]["trustUserCerts"])
        self.assertTrue(res["policyEntry"]["hasEntry"])
        self.assertIn("https://privacy.demo.example/doc.html", res["policyEntry"]["urls"])
        self.assertEqual(res["pierce"]["realApplication"], "com.demo.packed.RealApplication")
        self.assertIn("assets/payload.bin", res["pierce"]["hiddenDex"])
        self.assertIn("assets/plugin.jar!classes.dex", res["pierce"]["hiddenDex"])
        self.assertIn("native-api.demo.example", res["endpoints"]["domains"])

        sdk_ids = {s["id"] for s in judge._detect_sdks(res, "android")}  # noqa: SLF001
        self.assertTrue({"com.umeng", "com.umeng.share", "com.hyphenate", "com.amap.api", "io.rong", "com.kwad", "com.tencent.bugly"}.issubset(sdk_ids), sdk_ids)
        feat_map = {f["id"]: f for f in res["features"]}
        self.assertTrue(feat_map["ads_shake"]["hasShakeSignal"])
        findings = judge.evaluate(res, "android")
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

    def test_natural_dex_order_and_truncated_gate_downgrade(self):
        names = ["classes10.dex", "classes2.dex", "assets/dyn.dex", "classes.dex", "classes5.dex"]
        self.assertEqual(
            sorted(names, key=dex.dex_sort_key),
            ["classes.dex", "classes2.dex", "classes5.dex", "classes10.dex", "assets/dyn.dex"],
        )
        # 截断模式下缺失门禁应降级为「需实测」而非「倾向不符合」
        d_trig = _build_dex_with_methods([
            {"name": "Lcom/demo/Loc;", "methods": [
                {"name": "go", "invokes": [("Lcom/amap/api/location/AMapLocationClient;", "startLocation")]},
            ]},
        ])
        dg = dex_graph.merge_dex_graph_results(
            [("classes.dex", dex_graph.analyze_dex_bytes(d_trig, dex_name="classes.dex"))],
            truncated=True,
        )
        gate = next(g for g in dg["sdkComplianceGates"] if g["sdkId"] == "com.amap.api")
        self.assertEqual(gate["status"], "missing")
        self.assertEqual(gate["suggested"], "需实测")
        self.assertIn("预算上限", gate["detail"])

        # 原始 DEX 字节签名补捞可消除截断误报
        raw_hits = dex_graph.scan_raw_dex_gate_methods(
            b"Lcom/amap/api/location/AMapLocationClient;\x00updatePrivacyShow\x00updatePrivacyAgree\x00"
        )
        self.assertIn("com.amap.api:updatePrivacyShow", raw_hits)
        self.assertIn("com.amap.api:updatePrivacyAgree", raw_hits)

    def test_weex_separated_from_dcloud_and_mob_cn_fly(self):
        pkg_weex = {
            "format": "apk",
            "manifest": {"package": "com.demo.weexapp", "applicationName": "com.demo.App"},
            "nativeLibs": ["lib/arm64-v8a/libweexcore.so", "lib/arm64-v8a/libdexvmp.so"],
            "packages": ["cn.fly.verify", "com.tencent.qimei", "com.taobao.windvane"],
            "assets": [],
            "entries": [],
        }
        sdks = judge._detect_sdks(pkg_weex, "android")  # noqa: SLF001
        sdk_ids = {s["id"] for s in sdks}
        self.assertIn("com.taobao.weex", sdk_ids)
        self.assertNotIn("io.dcloud", sdk_ids)
        self.assertIn("com.mob.commons", sdk_ids)
        self.assertIn("com.mob.secverify", sdk_ids)
        self.assertIn("com.tencent.qimei", sdk_ids)
        self.assertIn("com.taobao.windvane", sdk_ids)
        packer = features.detect_packer_and_frameworks(pkg_weex, "android", detected_sdks=sdks)
        self.assertTrue(packer["packed"])
        self.assertIn("DEX-VMP 虚拟化壳", packer["packers"])
        self.assertIn("Apache Weex", packer["frameworks"])
        self.assertNotIn("DCloud uni-app / 5+", packer["frameworks"])

        # cn.fly 门禁
        d_fly = _build_dex_with_methods([
            {"name": "Lcom/demo/Auth;", "methods": [
                {"name": "login", "invokes": [
                    ("Lcn/fly/verify/FlyVerify;", "verify"),
                    ("Lcn/fly/MobSDK;", "submitPolicyGrantResult"),
                ]},
            ]},
        ])
        res_fly = dex_graph.analyze_dex_bytes(d_fly, dex_name="classes.dex")
        mob_gate = next(g for g in res_fly["sdkComplianceGates"] if g["sdkId"] == "com.mob")
        self.assertEqual(mob_gate["status"], "present")

    def test_o1_pkg_seg_set_matches_seg_match_exactly(self):
        samples = [
            "com.mobilebank.activity.MainActivity",
            "com.mob.secverify.SecVerify$1",
            "com/umeng/commonsdk/UMConfigure",
            "com.amap.api.location.AMapService:remote",
            "cn.fly.verify.FlyVerify",
        ]
        max_k = 6
        seg_set = judge._build_pkg_seg_set([s.lower() for s in samples], max_k)  # noqa: SLF001
        for key in (
            "com.mob",
            "com.mob.secverify",
            "com.umeng",
            "com.amap.api",
            "com.amap.api.location.amapservice",
            "cn.fly.verify",
            "com.mobile",
            "com.mob.sec",
        ):
            expected = any(judge._seg_match(s.lower(), key) for s in samples)  # noqa: SLF001
            actual = key.replace("/", ".") in seg_set
            self.assertEqual(actual, expected, f"mismatch for key={key}")


if __name__ == "__main__":
    unittest.main()
