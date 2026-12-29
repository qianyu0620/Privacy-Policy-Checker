# -*- coding: utf-8 -*-
"""v2.3 联网调研补强专项测试：
1. Android 隐蔽绕过（GET_INSTALLED_APPS、<queries> ACTION_MAIN、MediaDrm、queryIntentActivities、
   pm list packages、wlan0/address、Settings$Global device_name、ContentProvider 抢跑）
2. 新增 6 大国内 SDK 合规门禁（极光、MobSDK 必传、穿山甲 TTCustomController 子类、优量汇、快手、百度统计）
3. 卓信 ID（com.zx.sdk）与合合/百度 OCR 功能画像（ocr_identity）
4. 纯血鸿蒙 HarmonyOS NEXT `.hap` 原生解析、OHPM SDK 识别、缺失 reason 标 5.1.3.6 与附录导出
5. 七平台政策规则严格/宽松单调性 + 新词表（ODID/AAID/卓信ID/摇一摇/粘贴板）+ links.py 高敏传感器/人脸提示
"""
from __future__ import annotations

import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import api, detect, judge  # noqa: E402
from privacy_compliance import engine, links as links_mod  # noqa: E402
from privacy_compliance.model import CONFORM, NONCONFORM, PENDING  # noqa: E402
from scripts import privacy_cli  # noqa: E402


def _uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _mutf8_item(s: str) -> bytes:
    return _uleb128(len(s)) + s.encode("utf-8") + b"\x00"


def _build_dex_v23(class_specs):
    """构建支持 invoke + const-string + superclass 的最小合法 DEX。"""
    strings = []
    sidx = {}

    def sid(s: str) -> int:
        if s not in sidx:
            sidx[s] = len(strings)
            strings.append(s)
        return sidx[s]

    types = []
    tidx = {}

    def tid(desc: str) -> int:
        if desc not in tidx:
            sid(desc)
            tidx[desc] = len(types)
            types.append(desc)
        return tidx[desc]

    proto_shorty = sid("V")
    proto_ret = tid("V")
    methods = []
    midx = {}

    def mid(cls_desc: str, m_name: str) -> int:
        k = (cls_desc, m_name)
        if k not in midx:
            midx[k] = len(methods)
            methods.append((tid(cls_desc), 0, sid(m_name)))
        return midx[k]

    for spec in class_specs:
        tid(spec["name"])
        if spec.get("super"):
            tid(spec["super"])
        for m in spec.get("methods") or []:
            mid(spec["name"], m["name"])
            for s in m.get("strings") or []:
                sid(s)
            for c, mn in m.get("invokes") or []:
                mid(c, mn)

    pos = 0x70
    string_ids_off = pos; pos += len(strings) * 4
    type_ids_off = pos; pos += len(types) * 4
    proto_ids_off = pos; pos += 12
    method_ids_off = pos; pos += len(methods) * 8
    class_defs_off = pos; pos += len(class_specs) * 32

    str_offs = []
    data = bytearray()
    for s in strings:
        str_offs.append(pos + len(data))
        data += _mutf8_item(s)

    class_data_offs = []
    for spec in class_specs:
        m_entries = []
        for m in spec.get("methods") or []:
            insns = bytearray()
            for s in m.get("strings") or []:
                # const-string v0, string@idx (op 0x1A, 2 code units)
                insns += struct.pack("<HH", 0x001A, sid(s))
            for c, mn in m.get("invokes") or []:
                insns += struct.pack("<HHH", 0x0071, mid(c, mn), 0x0000)
            insns += struct.pack("<H", 0x000E)
            while (pos + len(data)) % 4 != 0:
                data.append(0)
            code_off = pos + len(data)
            data += struct.pack("<HHHHII", 1, 0, 0, 0, 0, len(insns) // 2) + bytes(insns)
            m_entries.append((mid(spec["name"], m["name"]), code_off))
        m_entries.sort(key=lambda kv: kv[0])
        while (pos + len(data)) % 4 != 0:
            data.append(0)
        class_data_offs.append(pos + len(data))
        data += _uleb128(0) + _uleb128(0) + _uleb128(len(m_entries)) + _uleb128(0)
        prev = 0
        for mi, coff in m_entries:
            data += _uleb128(mi - prev) + _uleb128(1) + _uleb128(coff)
            prev = mi

    file_size = pos + len(data)
    out = bytearray(file_size)
    out[:8] = b"dex\n035\x00"
    struct.pack_into("<I", out, 0x20, file_size)
    struct.pack_into("<I", out, 0x24, 0x70)
    struct.pack_into("<I", out, 0x28, 0x12345678)
    struct.pack_into("<II", out, 0x38, len(strings), string_ids_off)
    struct.pack_into("<II", out, 0x40, len(types), type_ids_off)
    struct.pack_into("<II", out, 0x48, 1, proto_ids_off)
    struct.pack_into("<II", out, 0x58, len(methods), method_ids_off)
    struct.pack_into("<II", out, 0x60, len(class_specs), class_defs_off)
    for i, so in enumerate(str_offs):
        struct.pack_into("<I", out, string_ids_off + i * 4, so)
    for i, td in enumerate(types):
        struct.pack_into("<I", out, type_ids_off + i * 4, sidx[td])
    struct.pack_into("<III", out, proto_ids_off, proto_shorty, proto_ret, 0)
    for i, (ci, pi, ni) in enumerate(methods):
        struct.pack_into("<HHI", out, method_ids_off + i * 8, ci, pi, ni)
    for i, spec in enumerate(class_specs):
        st = tidx[spec["super"]] if spec.get("super") else 0xFFFFFFFF
        struct.pack_into("<IIIIIIII", out, class_defs_off + i * 32, tidx[spec["name"]], 1, st, 0, 0xFFFFFFFF, 0, class_data_offs[i], 0)
    out[pos:] = data
    return bytes(out)


def _build_axml_with_queries_and_provider():
    ANDROID_NS = "http://schemas.android.com/apk/res/android"
    pkgs = ["com.demo.p1", "com.demo.p2", "com.demo.p3", "com.demo.p4", "com.demo.p5"]
    strings = [
        ANDROID_NS, "manifest", "package", "com.demo.stealth",
        "uses-permission", "name", "com.android.permission.GET_INSTALLED_APPS",
        "queries", "intent", "action", "android.intent.action.MAIN",
        "application", "provider", "androidx.startup.InitializationProvider",
    ] + pkgs
    sidx = {s: i for i, s in enumerate(strings)}

    s_offs = []
    s_data = bytearray()
    for s in strings:
        raw = s.encode("utf-8")
        s_offs.append(len(s_data))
        s_data += bytes([len(s), len(raw)]) + raw + b"\x00"
    while len(s_data) % 4 != 0:
        s_data.append(0)
    sp_hdr_sz = 28
    strings_start = sp_hdr_sz + len(strings) * 4
    sp = struct.pack("<HHIIIIII", 0x0001, sp_hdr_sz, strings_start + len(s_data), len(strings), 0, 1 << 8, strings_start, 0)
    sp += b"".join(struct.pack("<I", o) for o in s_offs) + bytes(s_data)

    def _start_el(tag, attrs):
        ab = bytearray()
        for a_ns, a_name, a_val in attrs:
            ab += struct.pack("<IIIHBBI", a_ns, a_name, a_val, 8, 0, 0x03, a_val)
        return struct.pack("<HHI", 0x0102, 16, 36 + len(ab)) + struct.pack("<II", 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", 0xFFFFFFFF, sidx[tag], 20, 20, len(attrs), 0, 0, 0) + bytes(ab)

    def _end_el(tag):
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[tag])

    body = bytearray()
    body += struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    body += _start_el("manifest", [(0xFFFFFFFF, sidx["package"], sidx["com.demo.stealth"])])
    body += _start_el("uses-permission", [(sidx[ANDROID_NS], sidx["name"], sidx["com.android.permission.GET_INSTALLED_APPS"])])
    body += _end_el("uses-permission")
    body += _start_el("queries", [])
    body += _start_el("intent", [])
    body += _start_el("action", [(sidx[ANDROID_NS], sidx["name"], sidx["android.intent.action.MAIN"])])
    body += _end_el("action")
    body += _end_el("intent")
    for pk in pkgs:
        body += _start_el("package", [(sidx[ANDROID_NS], sidx["name"], sidx[pk])])
        body += _end_el("package")
    body += _end_el("queries")
    body += _start_el("application", [])
    body += _start_el("provider", [(sidx[ANDROID_NS], sidx["name"], sidx["androidx.startup.InitializationProvider"])])
    body += _end_el("provider")
    body += _end_el("application")
    body += _end_el("manifest")
    body += struct.pack("<HHIII", 0x0101, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    return struct.pack("<HHI", 0x0003, 8, 8 + len(sp) + len(body)) + sp + bytes(body)


class TestV23WebResearchEnhancements(unittest.TestCase):
    def test_android_stealth_bypass_provider_and_new_sdk_gates(self):
        dex = _build_dex_v23([
            {
                "name": "Lcom/demo/stealth/SneakyProvider;",
                "super": "Landroid/content/ContentProvider;",
                "methods": [
                    {"name": "onCreate", "invokes": [
                        ("Lcom/zx/sdk/api/ZXManager;", "init"),
                        ("Lcom/mob/secverify/SecVerify;", "verify"),
                    ]},
                ],
            },
            {
                "name": "Lcom/demo/stealth/MyTTController;",
                "super": "Lcom/bytedance/sdk/openadsdk/TTCustomController;",
                "methods": [],
            },
            {
                "name": "Lcom/demo/stealth/ProbeUtil;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {"name": "runShell", "strings": ["pm list packages"], "invokes": [
                        ("Ljava/lang/Runtime;", "exec"),
                    ]},
                    {"name": "readMac", "strings": ["/sys/class/net/wlan0/address"], "invokes": [
                        ("Ljava/io/FileInputStream;", "<init>"),
                    ]},
                    {"name": "readName", "strings": ["device_name"], "invokes": [
                        ("Landroid/provider/Settings$Global;", "getString"),
                    ]},
                    {"name": "misc", "invokes": [
                        ("Landroid/media/MediaDrm;", "getPropertyByteArray"),
                        ("Landroid/content/pm/PackageManager;", "queryIntentActivities"),
                        ("Lcom/bytedance/sdk/openadsdk/TTAdSdk;", "init"),
                        ("Lcom/baidu/ocr/sdk/OCR;", "getInstance"),
                    ]},
                ],
            },
        ])
        axml = _build_axml_with_queries_and_provider()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", dex)

        res = api.parse_bytes(buf.getvalue(), "stealth.apk")
        self.assertIn("android.intent.action.MAIN", res["manifest"]["queriesIntents"])
        self.assertEqual(len(res["manifest"]["queriesPackages"]), 5)

        chains = {c["api"]: c for c in res["dexGraph"]["callChains"]}
        self.assertIn("Runtime.exec(pm list packages)", chains)
        self.assertEqual(chains["Runtime.exec(pm list packages)"]["suggested"], "倾向不符合")
        self.assertIn("FileInputStream.<init>(wlan0/address)", chains)
        self.assertEqual(chains["FileInputStream.<init>(wlan0/address)"]["suggested"], "倾向不符合")
        self.assertIn("Settings$Global.getString(device_name)", chains)
        self.assertIn("MediaDrm.getPropertyByteArray", chains)
        self.assertIn("PackageManager.queryIntentActivities", chains)

        # ContentProvider 抢跑
        self.assertTrue(any("ContentProvider" in e["detail"] for e in res["dexGraph"]["earlyInitRisks"]), res["dexGraph"]["earlyInitRisks"])

        # SDK 门禁：Mob 缺失 -> 倾向不符合；穿山甲有 TTCustomController 子类 -> present
        gates = {g["sdkId"]: g for g in res["dexGraph"]["sdkComplianceGates"]}
        self.assertEqual(gates["com.mob"]["status"], "missing")
        self.assertEqual(gates["com.mob"]["suggested"], "倾向不符合")
        self.assertEqual(gates["com.bytedance.openadsdk"]["status"], "present")

        # 卓信 ID 与 OCR 功能画像
        sdk_ids = {s["id"] for s in judge._detect_sdks(res, "android")}  # noqa: SLF001
        self.assertIn("com.zx.sdk", sdk_ids)
        self.assertIn("com.baidu.ocr", sdk_ids)
        self.assertIn("ocr_identity", {f["id"] for f in res["features"]})

        # 判定层：GET_INSTALLED_APPS、queries ACTION_MAIN、provider 抢跑、全部 待核实
        findings = judge.evaluate(res, "android", policy="本应用重视隐私。")
        by_no = {f["no"]: f for f in findings}
        self.assertIn("manifest.queries.main", by_no["5.7.2.1"]["sources"])
        self.assertIn("manifest.provider.early", by_no["5.2.1.7"]["sources"])
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

    def test_harmony_hap_native_parse_judge_and_export(self):
        self.assertEqual(detect.detect_path("entry-default.hap"), "hap")
        module_json = {
            "app": {"bundleName": "com.demo.harmony", "versionName": "1.2.0", "versionCode": 120, "vendor": "Demo"},
            "module": {
                "name": "entry",
                "type": "entry",
                "requestPermissions": [
                    {"name": "ohos.permission.APP_TRACKING_CONSENT"},
                    {"name": "ohos.permission.READ_PASTEBOARD", "reason": "用于口令粘贴"},
                    {"name": "ohos.permission.LOCATION", "reason": "用于附近网点定位"},
                ],
                "abilities": [{
                    "name": "EntryAbility",
                    "exported": True,
                    "skills": [{"actions": ["ohos.intent.action.home", "wxentity.action.open"]}],
                }],
            },
        }
        abc_blob = (
            b"abc\x00@ohos.identifier.oaid\x00@ohos.pasteboard\x00@ohos.sensor\x00"
            b"@amap/amap_lbs_location\x00@umeng/analytics\x00@tencent/wechat_open_sdk\x00"
            b"http://hm-track.thirdparty.net/log\x00"
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("module.json", json.dumps(module_json, ensure_ascii=False).encode("utf-8"))
            zf.writestr("ets/modules.abc", abc_blob)
        res = api.parse_bytes(buf.getvalue(), "entry-default.hap")
        self.assertEqual(res["format"], "hap")
        self.assertEqual(res["bundleId"], "com.demo.harmony")
        self.assertIn("@amap/amap_lbs_location", res["ohpmPackages"])
        self.assertEqual(len(res["missingPermissionReasons"]), 1)
        self.assertEqual(res["missingPermissionReasons"][0]["name"], "ohos.permission.APP_TRACKING_CONSENT")

        sdk_ids = {s["id"] for s in judge._detect_sdks(res, "harmony")}  # noqa: SLF001
        self.assertTrue({"com.amap.api", "com.umeng", "com.tencent.mm.opensdk"}.issubset(sdk_ids), sdk_ids)
        self.assertEqual(judge.platform_mismatch(res, "harmony"), "")
        self.assertIn("鸿蒙", judge.platform_mismatch(res, "ios"))

        findings = judge.evaluate(res, "harmony", policy="本鸿蒙应用保护您的隐私。")
        by_no = {f["no"]: f for f in findings}
        self.assertEqual(by_no["5.1.3.6"]["suggested"], "倾向不符合")
        self.assertIn("endpoint:http", by_no["5.8.6.1"]["sources"])
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

        res["findings"] = findings
        with tempfile.TemporaryDirectory() as td:
            ex = privacy_cli.cmd_export({
                "platform": "harmony", "productName": "鸿蒙附录联调",
                "outDir": td, "rows": [], "includePkgAppendix": True, "artifact": res,
            })
            self.assertTrue(ex["ok"])

    def test_rules_monotonicity_and_links_sensor_biometric(self):
        sample_policies = [
            "我们重视您的隐私。本应用集成第三方HAR包用于提供地图服务，使用ODID、AAID及卓信ID进行风控，读取粘贴板口令仅在本地处理不会上传，调用加速度计实现摇一摇功能并保障风控安全。",
            "本服务不收集任何个人信息。",
        ]
        for plat in ("weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios"):
            for text in sample_policies:
                p_obj = privacy_cli._policy_from_text(text)  # noqa: SLF001
                s_map = {f.no: f.conclusion for f in engine.analyze(p_obj, plat, standard="strict")}
                l_map = {f.no: f.conclusion for f in engine.analyze(p_obj, plat, standard="lenient")}
                for no, s_conc in s_map.items():
                    if s_conc == CONFORM:
                        self.assertEqual(l_map[no], CONFORM, f"{plat} {no}: strict CONFORM but lenient={l_map[no]}")

        # 验证鸿蒙新词表命中（hybrid 模式政策齐全返回 待核实，缺失返回 不符合）
        hm_text = "本应用收集ODID、AAID与卓信ID，仅在用户主动粘贴口令时读取粘贴板且不上传，调用加速度计与陀螺仪用于摇一摇与风控安全。"
        hm_map = {f.no: f for f in engine.analyze(privacy_cli._policy_from_text(hm_text), "harmony", standard="strict")}  # noqa: SLF001
        self.assertEqual(hm_map["5.7.10.1"].conclusion, PENDING)
        self.assertEqual(hm_map["5.5.1.8"].conclusion, PENDING)
        hm_miss = {f.no: f for f in engine.analyze(privacy_cli._policy_from_text("本应用不收集信息。"), "harmony", standard="strict")}  # noqa: SLF001
        self.assertEqual(hm_miss["5.7.10.1"].conclusion, NONCONFORM)
        self.assertEqual(hm_miss["5.5.1.8"].conclusion, NONCONFORM)

        # 验证 links.py 传感器/生物识别识别为高敏并进入 undisclosedHints
        analyzed = links_mod._analyze_remote_content(  # noqa: SLF001
            {
                "ok": True, "status": "ok_policy", "httpStatus": 200, "title": "示例SDK隐私政策",
                "text": "本SDK会采集加速度传感器、陀螺仪及人脸识别活体检测信息，用于实现广告交互与身份核验。",
                "url": "https://sdk-demo.example/privacy",
                "finalUrl": "https://sdk-demo.example/privacy",
            },
            {"url": "https://sdk-demo.example/privacy", "role": "sdk_policy", "subject": "示例SDK", "context": "我们接入示例SDK用于提供广告展示与身份核验相关业务服务。"},
        )
        self.assertIn("传感器信息", analyzed["categories"])
        self.assertIn("生物识别/人脸证照", analyzed["categories"])
        self.assertIn("传感器信息", analyzed["undisclosedHints"])
        self.assertIn("生物识别/人脸证照", analyzed["undisclosedHints"])


if __name__ == "__main__":
    unittest.main()
