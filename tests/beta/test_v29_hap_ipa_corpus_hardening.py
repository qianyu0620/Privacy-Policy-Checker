# -*- coding: utf-8 -*-
"""v2.9 真实 HAP / IPA 语料补强回归测试（全合成样本，不含任何真实开发者信息）。"""
from __future__ import annotations

import io
import json
import plistlib
import struct
import sys
import unittest
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import api, hap, ipa, judge  # noqa: E402


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in entries.items():
            zf.writestr(k, v)
    return buf.getvalue()


def _build_restool5_index(items: list[tuple[int, str, str]]) -> bytes:
    """构造最小 Restool 5.x 二进制 resources.index：[(res_id, key, value), ...]。"""
    buf = bytearray(b"Restool " + b"\x00" * 128)
    for rid, key, val in items:
        vb = val.encode("utf-8") + b"\x00"
        kb = key.encode("ascii") + b"\x00"
        rsize = 12 + 2 + len(vb) + 2 + len(kb)
        buf += struct.pack("<III", rsize, 9, rid)
        buf += struct.pack("<H", len(vb)) + vb
        buf += struct.pack("<H", len(kb)) + kb
    return bytes(buf)


def _build_restool_v2_index(items: list[tuple[int, str, str]]) -> bytes:
    """构造最小 RestoolV2 6.x 二进制 resources.index（含 IDSS + DATA + 字符串池）。"""
    hdr = b"RestoolV2\x00" + b"\x00" * 22
    idss = bytearray(b"IDSS")
    for rid, key, _val in items:
        kb = key.encode("ascii")
        idss += struct.pack("<II", rid, len(kb)) + kb

    # 预计算 DATA 段大小，以便将字符串池放在 DATA 之后并使用准确绝对偏移
    recs_size = sum(12 + 8 for _ in items)
    data_hdr_sz = 12  # b"DATA" + u32 data_size + u32 rec_count
    pool_base = len(hdr) + len(idss) + data_hdr_sz + recs_size

    pool = bytearray()
    recs = bytearray()
    for rid, _key, val in items:
        vb = val.encode("utf-8") + b"\x00"
        val_off = pool_base + len(pool)
        pool += struct.pack("<H", len(vb)) + vb
        recs += struct.pack("<III", rid, 20, 1)
        recs += struct.pack("<II", 0, val_off)

    data_size = 4 + len(recs)  # count(4) + recs
    data_sec = b"DATA" + struct.pack("<II", data_size, len(items)) + bytes(recs)
    return hdr + bytes(idss) + data_sec + bytes(pool)


def _inject_hap_sign_block(hap_zip: bytes, profile_obj: dict, version: int = 3) -> bytes:
    """在 ZIP Central Directory 之前插入合成 `<hap sign block>` 并同步更新 EOCD 偏移。"""
    eocd = hap_zip.rfind(b"PK\x05\x06")
    assert eocd >= 0
    cd_off = struct.unpack_from("<I", hap_zip, eocd + 16)[0]
    prof_bytes = json.dumps(profile_obj, ensure_ascii=False).encode("utf-8")
    # 1 entry header (12B) + profile payload + footer (32B)
    boff = 12
    blk_sz = boff + len(prof_bytes) + 32
    entry = struct.pack("<III", 0x20000002, len(prof_bytes), boff)
    footer = struct.pack("<IQ16sI", 1, blk_sz, b"<hap sign block>", version)
    sign_block = entry + prof_bytes + footer

    out = bytearray(hap_zip[:cd_off] + sign_block + hap_zip[cd_off:])
    new_eocd = eocd + len(sign_block)
    struct.pack_into("<I", out, new_eocd + 16, cd_off + len(sign_block))
    return bytes(out)


def _build_minimal_macho64(symbols: list[str], entitlements_dict: dict | None = None) -> bytes:
    """构造最小 ARM64 Thin Mach-O（含 LC_SYMTAB，及可选 0xFADE7171 XML Entitlements）。"""
    strtab = bytearray(b"\x00")
    str_offs = []
    for s in symbols:
        str_offs.append(len(strtab))
        strtab += s.encode("ascii") + b"\x00"
    nlists = b"".join(struct.pack("<IBBHQ", off, 0x01, 0, 0, 0) for off in str_offs)

    hdr_sz = 32
    sym_cmd_sz = 24
    symoff = hdr_sz + sym_cmd_sz
    stroff = symoff + len(nlists)
    macho_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, sym_cmd_sz, 0, 0)
    sym_cmd = struct.pack("<IIIIII", 0x02, sym_cmd_sz, symoff, len(symbols), stroff, len(strtab))
    blob = macho_hdr + sym_cmd + nlists + bytes(strtab)

    if entitlements_dict:
        xml_bytes = plistlib.dumps(entitlements_dict, fmt=plistlib.FMT_XML)
        blob += b"\xfa\xde\x71\x71" + struct.pack(">I", 8 + len(xml_bytes)) + xml_bytes
    return blob


def _make_notices_z(pkg_names: list[str]) -> bytes:
    blocks = []
    for name in pkg_names:
        blocks.append(f"{name}\n\nMIT License\nCopyright Example\n")
    raw = ("\n" + ("-" * 80) + "\n").join(blocks).encode("utf-8")
    return zlib.compress(raw)


class TestV29HapCorpusHardening(unittest.TestCase):
    def test_restool5_resources_index_resolution(self):
        ri = _build_restool5_index([
            (0x01000001, "app_name", "合成鸿蒙五代"),
            (0x01000002, "loc_reason", "用于展示附近服务网点位置"),
        ])
        mod = {
            "app": {
                "bundleName": "com.synthetic.hm5",
                "versionName": "1.0.0",
                "label": "$string:app_name",
                "labelId": 0x01000001,
            },
            "module": {
                "name": "entry",
                "type": "entry",
                "requestPermissions": [
                    {
                        "name": "ohos.permission.LOCATION",
                        "reason": "$string:loc_reason",
                        "reasonId": 0x01000002,
                    }
                ],
            },
        }
        hap_bytes = _make_zip({
            "module.json": json.dumps(mod).encode("utf-8"),
            "resources.index": ri,
        })
        res = hap.parse_hap(hap_bytes, "hm5.hap")
        self.assertEqual(res["appName"], "合成鸿蒙五代")
        self.assertEqual(res["harmonyPermissions"][0]["reasonResolved"], "用于展示附近服务网点位置")
        self.assertEqual(res["vaguePermissionReasons"], [])

    def test_restool_v2_resources_index_resolution_and_vague_reason(self):
        ri = _build_restool_v2_index([
            (0x01000010, "app_name", "DemoHM"),
            (0x01000011, "cam_reason", "用于扫码识别文档并导入内容"),
            (0x01000012, "clip_reason", "DemoHM"),
        ])
        mod = {
            "app": {
                "bundleName": "com.synthetic.hm6",
                "versionName": "2.0.0",
                "label": "$string:app_name",
                "labelId": 0x01000010,
            },
            "module": {
                "name": "entry",
                "type": "entry",
                "requestPermissions": [
                    {
                        "name": "ohos.permission.CAMERA",
                        "reason": "$string:cam_reason",
                        "reasonId": 0x01000011,
                    },
                    {
                        "name": "ohos.permission.READ_PASTEBOARD",
                        "reason": "$string:clip_reason",
                    },
                ],
            },
        }
        hap_bytes = _make_zip({
            "module.json": json.dumps(mod).encode("utf-8"),
            "resources.index": ri,
        })
        res = hap.parse_hap(hap_bytes, "hm6.hap")
        self.assertEqual(res["appName"], "DemoHM")
        by_name = {p["name"]: p["reasonResolved"] for p in res["harmonyPermissions"]}
        self.assertEqual(by_name["ohos.permission.CAMERA"], "用于扫码识别文档并导入内容")
        self.assertEqual(by_name["ohos.permission.READ_PASTEBOARD"], "DemoHM")
        vague_names = {v["name"] for v in res["vaguePermissionReasons"]}
        self.assertIn("ohos.permission.READ_PASTEBOARD", vague_names)
        findings = judge.evaluate(res, "harmony")
        f_by_no = {f["no"]: f for f in findings}
        self.assertIn("5.1.3.6", f_by_no)
        self.assertEqual(f_by_no["5.1.3.6"]["suggested"], "倾向不符合")

    def test_hap_signature_block_v3_full_and_tail_slice(self):
        base_hap = _make_zip({
            "module.json": json.dumps({
                "app": {"bundleName": "com.synthetic.signed", "versionName": "1.2.3", "label": "已签名演示"},
                "module": {"name": "entry", "type": "entry", "requestPermissions": []},
            }).encode("utf-8"),
        })
        profile = {
            "type": "debug",
            "bundle-info": {"developer-id": "SYNTHETIC_DEV_01"},
            "acls": {"allowed-acls": ["ohos.permission.READ_PASTEBOARD"]},
        }
        signed_hap = _inject_hap_sign_block(base_hap, profile, version=3)

        sig_full = hap.parse_hap_signature(signed_hap)
        self.assertIsNotNone(sig_full)
        self.assertEqual(sig_full["schemes"], ["hap-v3"])
        self.assertEqual(sig_full["profileType"], "debug")
        self.assertEqual(sig_full["developerId"], "SYNTHETIC_DEV_01")
        self.assertEqual(sig_full["allowedAcls"], ["ohos.permission.READ_PASTEBOARD"])

        # 尾部切片模式（模拟大 HAP 仅读末尾若干字节）
        tail = signed_hap[-256:]
        sig_tail = hap.parse_hap_signature(tail, total_size=len(signed_hap))
        self.assertIsNotNone(sig_tail)
        self.assertEqual(sig_tail["schemes"], ["hap-v3"])
        self.assertEqual(sig_tail["profileType"], "debug")
        self.assertEqual(sig_tail["developerId"], "SYNTHETIC_DEV_01")

        parsed = api.parse_bytes(signed_hap, "signed.hap")
        self.assertEqual(parsed["signature"]["profileType"], "debug")
        findings = judge.evaluate(parsed, "harmony")
        f_by_no = {f["no"]: f for f in findings}
        self.assertIn("5.8.6.1", f_by_no)
        self.assertTrue(any("debug" in e for e in f_by_no["5.8.6.1"]["evidence"]))

    def test_harmony_colon_markers_flutter_gates_crosscheck_and_app_archive(self):
        entry_mod = {
            "app": {"bundleName": "com.synthetic.superhm", "versionName": "3.1.0", "label": "超感鸿蒙"},
            "module": {
                "name": "entry",
                "type": "entry",
                "querySchemes": ["weixin", "alipays"],
                "requestPermissions": [
                    {"name": "ohos.permission.LOCATION_IN_BACKGROUND", "reason": "用于导航期间后台记录行程轨迹"},
                    {"name": "ohos.permission.ACCESS_BIOMETRIC", "reason": "用于开启应用锁时进行身份校验"},
                ],
            },
        }
        abc_blob = b" ".join([
            b"@ohos:pasteboard",
            b"@ohos:identifier.oaid",
            b"@ohos:userIAM.userAuth",
            b"@amap/amap_lbs_location",
        ])
        entry_hap = _make_zip({
            "module.json": json.dumps(entry_mod).encode("utf-8"),
            "ets/modules.abc": abc_blob,
            "libs/arm64-v8a/libflutter.so": b"ELFflutter",
            "resources/rawfile/flutter_assets/NOTICES.Z": _make_notices_z(["device_info_plus", "flutter_inappwebview"]),
        })

        res = hap.parse_hap(entry_hap, "entry.hap")
        hit_markers = {h["marker"] for h in res["apiRefs"]["hits"]}
        self.assertIn("@ohos:pasteboard", hit_markers)
        self.assertIn("@ohos:identifier.oaid", hit_markers)
        self.assertIn("@ohos:userIAM.userAuth", hit_markers)
        self.assertIn("device_info_plus", res["flutterPlugins"])
        self.assertIn("flutter_inappwebview", res["flutterPlugins"])
        self.assertIn("Flutter", res["packer"]["frameworks"])
        gates = {g["sdkId"]: g for g in res["sdkComplianceGates"]}
        self.assertIn("com.amap.api", gates)
        self.assertEqual(gates["com.amap.api"]["status"], "missing")

        findings = judge.evaluate(res, "harmony", policy="本应用仅收集账号信息。")
        sources = {s for f in findings for s in f.get("sources") or []}
        f_nos = {f["no"] for f in findings}
        self.assertIn("5.7.2.1", f_nos)
        self.assertIn("5.2.1.7", f_nos)
        self.assertIn("cross:hap:pasteboard", sources)
        self.assertIn("cross:hap:oaid", sources)
        self.assertIn("cross:hap:bg-location", sources)
        self.assertIn("cross:hap:biometric", sources)

        # 多模块 .app 合并测试
        feature_hap = _make_zip({
            "module.json": json.dumps({
                "app": {"bundleName": "com.synthetic.superhm", "versionName": "3.1.0"},
                "module": {
                    "name": "feature",
                    "type": "feature",
                    "querySchemes": ["taobao"],
                    "requestPermissions": [
                        {"name": "ohos.permission.MICROPHONE", "reason": "用于语音搜索输入"},
                    ],
                },
            }).encode("utf-8"),
            "ets/modules.abc": b"@ohos:multimedia.audio",
        })
        app_bundle = _make_zip({"entry.hap": entry_hap, "feature.hap": feature_hap})
        merged = api.parse_bytes(app_bundle, "demo.app")
        self.assertEqual(merged["format"], "hap")
        self.assertEqual(merged["moduleCount"], 2)
        self.assertIn("ohos.permission.MICROPHONE", merged["permissions"])
        self.assertIn("ohos.permission.LOCATION_IN_BACKGROUND", merged["permissions"])
        self.assertIn("taobao", merged["querySchemes"])
        self.assertIn("@ohos:multimedia.audio", {h["marker"] for h in merged["apiRefs"]["hits"]})


class TestV29IpaCorpusHardening(unittest.TestCase):
    def test_ipa_localization_entitlements_appex_flutter_and_crosschecks(self):
        info_plist = {
            "CFBundleIdentifier": "com.synthetic.iosdemo",
            "CFBundleDisplayName": "Placeholder",
            "CFBundleShortVersionString": "4.2.0",
            "CFBundleVersion": "420",
            "CFBundleExecutable": "Demo",
            "MinimumOSVersion": "15.0",
            "LSApplicationQueriesSchemes": ["weixin", "alipays"],
            "UIBackgroundModes": ["location", "voip"],
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoadsInWebContent": True,
                "NSExceptionDomains": {
                    "legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True},
                },
            },
            "NSLocationUsageDescription": "用于提供基于当前位置的服务推荐",
            "NSCameraUsageDescription": "Camera",
        }
        zh_strings = (
            '/* Localized InfoPlist */\n'
            '"CFBundleDisplayName" = "测试苹果端";\n'
            '"NSCameraUsageDescription" = "用于扫码登录与拍摄头像照片";\n'
        ).encode("utf-8")
        privacy_manifest = plistlib.dumps({"NSPrivacyAccessedAPITypes": []}, fmt=plistlib.FMT_XML)
        main_macho = _build_minimal_macho64(
            ["_mach_absolute_time", "_OBJC_CLASS_$_WKWebView"],
            entitlements_dict={
                "keychain-access-groups": ["TEAMID1234.com.synthetic.iosdemo"],
                "aps-environment": "production",
                "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
            },
        )
        tunnel_macho = _build_minimal_macho64(["_OBJC_CLASS_$_NEPacketTunnelProvider"])

        ipa_bytes = _make_zip({
            "Payload/Demo.app/Info.plist": plistlib.dumps(info_plist, fmt=plistlib.FMT_BINARY),
            "Payload/Demo.app/zh-Hans.lproj/InfoPlist.strings": zh_strings,
            "Payload/Demo.app/PrivacyInfo.xcprivacy": privacy_manifest,
            "Payload/Demo.app/Demo": main_macho,
            "Payload/Demo.app/PlugIns/Tunnel.appex/Tunnel": tunnel_macho,
            "Payload/Demo.app/Frameworks/App.framework/flutter_assets/NOTICES.Z": _make_notices_z(
                ["sentry_flutter", "mobile_scanner"]
            ),
        })

        res = ipa.parse_ipa(ipa_bytes, "demo.ipa")
        self.assertEqual(res["appName"], "测试苹果端")
        usage_map = {u["key"]: u["text"] for u in res["usage"]}
        self.assertEqual(usage_map["NSCameraUsageDescription"], "用于扫码登录与拍摄头像照片")
        self.assertIn("NSLocationUsageDescription", usage_map)
        self.assertEqual(res["querySchemes"], ["weixin", "alipays"])
        self.assertEqual(sorted(res["backgroundModes"]), ["location", "voip"])
        self.assertTrue(res["atsDetail"]["allowArbitraryLoadsInWebContent"])
        self.assertEqual(res["atsDetail"]["exceptionHttpDomains"], ["legacy.example.com"])

        ent = res["macho"]["entitlements"]
        self.assertEqual(ent["keychainAccessGroups"], ["TEAMID1234.com.synthetic.iosdemo"])
        self.assertEqual(ent["apsEnvironment"], "production")
        self.assertEqual(ent["networkExtensions"], ["packet-tunnel-provider"])

        syms = {s["symbol"] for s in res["macho"]["sensitiveSymbols"]}
        self.assertIn("NEPacketTunnelProvider", syms)
        self.assertIn("mach_absolute_time", syms)
        self.assertIn("sentry_flutter", res["flutterPlugins"])
        self.assertIn("mobile_scanner", res["flutterPlugins"])

        sdk_ids = {s.get("id") for s in judge._detect_sdks(res, "ios")}  # noqa: SLF001
        self.assertIn("io.sentry", sdk_ids)
        self.assertIn("dev.steenbakker.mobile_scanner", sdk_ids)

        findings = judge.evaluate(res, "ios", policy="我们仅在前台使用期间获取位置。")
        f_by_no = {f["no"]: f for f in findings}
        sources = {s for f in findings for s in f.get("sources") or []}
        self.assertIn("5.7.3.1", f_by_no)
        self.assertTrue(
            any("PrivacyInfo.xcprivacy" in e and "mach_absolute_time" in e for e in f_by_no["5.7.3.1"]["evidence"])
        )
        self.assertIn("cross:ios:bg-location", sources)
        self.assertIn("cross:ios:aps-undisclosed", sources)
        self.assertIn("ATS:exceptions", sources)
        self.assertIn("ATS:webview", sources)
        self.assertIn("LSApplicationQueriesSchemes", sources)


if __name__ == "__main__":
    unittest.main()
