# -*- coding: utf-8 -*-
"""Regression tests for packed enterprise IM & national super-app APKs (v2.4.3).

All fixtures use strictly synthetic, generic identifiers.
"""
from __future__ import annotations

import io
import struct
import unittest
import zipfile

from beta_package_analysis import api, axml, features, judge

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _build_manifest_axml(
    package: str,
    app_name: str,
    perms: list[str] | None = None,
    components: list[tuple[str, str]] | None = None,
    queries_pkgs: list[str] | None = None,
) -> bytes:
    """Build a minimal compiled binary AXML manifest with permissions, components, and queries."""
    perms = perms or []
    components = components or []
    queries_pkgs = queries_pkgs or []
    res_defs = [(0x01010003, "name")]
    strings = ["name", ANDROID_NS, "manifest", "package", package, "application", app_name, "uses-permission", "queries"]
    for tag, cname in components:
        if tag not in strings:
            strings.append(tag)
        if cname not in strings:
            strings.append(cname)
    for p in perms:
        if p not in strings:
            strings.append(p)
    for qp in queries_pkgs:
        if qp not in strings:
            strings.append(qp)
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
    rm_body = b"".join(struct.pack("<I", rid) for rid, _nm in res_defs)
    rm = struct.pack("<HHI", 0x0180, 8, 8 + len(rm_body)) + rm_body

    def _start_el(tag: str, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
        abuf = bytearray()
        for ans, anm, araw, vt, vd in attrs:
            abuf += struct.pack("<IIIHBBI", ans, anm, araw, 8, 0, vt, vd)
        return (
            struct.pack("<HHI", 0x0102, 16, 36 + len(abuf))
            + struct.pack("<II", 1, 0xFFFFFFFF)
            + struct.pack("<IIHHHHHH", 0xFFFFFFFF, sidx[tag], 20, 20, len(attrs), 0, 0, 0)
            + bytes(abuf)
        )

    def _end_el(tag: str) -> bytes:
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[tag])

    body = bytearray()
    body += struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    body += _start_el("manifest", [(0xFFFFFFFF, sidx["package"], sidx[package], axml.TYPE_STRING, sidx[package])])
    for p in perms:
        body += _start_el("uses-permission", [(sidx[ANDROID_NS], 0, sidx[p], axml.TYPE_STRING, sidx[p])])
        body += _end_el("uses-permission")
    if queries_pkgs:
        body += _start_el("queries", [])
        for qp in queries_pkgs:
            body += _start_el("package", [(sidx[ANDROID_NS], 0, sidx[qp], axml.TYPE_STRING, sidx[qp])])
            body += _end_el("package")
        body += _end_el("queries")
    body += _start_el("application", [(sidx[ANDROID_NS], 0, sidx[app_name], axml.TYPE_STRING, sidx[app_name])])
    for tag, cname in components:
        body += _start_el(tag, [(sidx[ANDROID_NS], 0, sidx[cname], axml.TYPE_STRING, sidx[cname])])
        body += _end_el(tag)
    body += _end_el("application")
    body += _end_el("manifest")
    body += struct.pack("<HHIII", 0x0101, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    total = 8 + len(sp) + len(rm) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp + rm + bytes(body)


class TestRealworldPackedManifestAndSuperappRegressions(unittest.TestCase):
    def test_enterprise_360_packer_manifest_sdk_recovery_and_queries_guard(self):
        mani = _build_manifest_axml(
            package="com.demo.enterpriseim",
            app_name="mi.omed.moc.StubApp",
            perms=[
                "com.coloros.mcs.permission.RECIEVE_MCS_MESSAGE",
                "com.hihonor.push.permission.READ_PUSH_NOTIFICATION_INFO",
                "com.meizu.flyme.push.permission.RECEIVE",
                "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
                "freemme.permission.msa",
            ],
            components=[
                ("service", "com.xiaomi.mipush.sdk.PushMessageHandler"),
                ("service", "com.vivo.push.sdk.service.CommandClientService"),
                ("activity", "com.huawei.hms.hmsscankit.ScanKitActivity"),
                ("service", "com.tencent.tbs.one.optional.TBSOneStandaloneService"),
                ("provider", "com.just.agentweb.AgentWebFileProvider"),
            ],
            queries_pkgs=["com.baidu.BaiduMap"],
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", mani)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
            zf.writestr("assets/.jgapp", b"jg")
            zf.writestr("assets/libjgxyz12_a64.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libCtaApiLib.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libjingle_peerconnection_so.so", b"\x7fELF")

        res = api.parse_bytes(buf.getvalue(), "demo-enterprise.apk")
        self.assertTrue(res["packer"]["packed"])
        self.assertIn("360 加固保", res["packer"]["packers"])

        sdks = judge._detect_sdks(judge._facts(res), "android")  # noqa: SLF001
        sdk_ids = {s["id"] for s in sdks}
        self.assertTrue({
            "com.qihoo.util",
            "com.xiaomi.push",
            "com.vivo.push",
            "com.coloros.mcs",
            "com.hihonor.push",
            "com.meizu.push",
            "com.huawei.hms.scankit",
            "com.tencent.smtt",
            "com.just.agentweb",
            "com.chinatelecom",
            "org.webrtc",
        }.issubset(sdk_ids), sdk_ids)
        # <queries> target package must NOT be falsely treated as an integrated SDK
        self.assertNotIn("com.baidu.map", sdk_ids)

        findings = judge.evaluate(res, "android")
        by_no = {f["no"]: f for f in findings}
        # Packed APK with no plaintext policy string must emit low-confidence 5.1.1.1 with caveat
        self.assertIn("5.1.1.1", by_no)
        self.assertEqual(by_no["5.1.1.1"]["confidence"], "low")
        self.assertIn("加壳", by_no["5.1.1.1"]["evidence"][0])
        self.assertIn("android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION", by_no["5.7.9.1"]["sources"])
        self.assertIn("freemme.permission.msa", by_no["5.8.7.1"]["sources"])
        self.assertFalse(any(f["kind"] == "permission-unused" for f in findings))
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

    def test_superapp_shake_ad_biometric_and_bank_pay_sdks(self):
        mani = _build_manifest_axml(
            package="com.demo.travelapp",
            app_name="com.secneo.apkwrapper.AW",
            perms=[
                "cn.org.ifaa.permission.USE_IFAA_MANAGER",
                "android.permission.USE_FACERECOGNITION",
                "android.permission.READ_PRECISE_PHONE_STATE",
            ],
            components=[
                ("activity", "com.beizi.ad.AdActivity"),
                ("activity", "com.tencent.could.huiyansdk.activitys.MainAuthActivity"),
                ("activity", "com.dtf.face.ui.ToygerPortActivity"),
                ("activity", "com.esandinfo.etas.activity.FaceAuthActivity"),
                ("activity", "com.cmbchina.pb.CMBSchemeActivity"),
                ("activity", "com.icbc.paysdk.webview.PayWebView"),
                ("activity", "com.jdpaysdk.author.AuthorActivity"),
            ],
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", mani)
            zf.writestr("classes.dex", b"dex\n035\x00" + "SensorEventListener 隐私政策".encode("utf-8"))
            zf.writestr("lib/arm64-v8a/libbrcrash.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libturingmfa.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libindoorLocation.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libcrashsdk.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libmmkv.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libsqlcipher.so", b"\x7fELF")

        res = api.parse_bytes(buf.getvalue(), "demo-travel.apk")
        sdks = judge._detect_sdks(judge._facts(res), "android")  # noqa: SLF001
        sdk_ids = {s["id"] for s in sdks}
        self.assertTrue({
            "com.beizi.ad",
            "com.tencent.wbcloud",
            "com.dtf.face",
            "com.esandinfo",
            "com.cmbchina.pb",
            "com.icbc.paysdk",
            "com.jdpaysdk",
            "com.bonree.sdk",
            "com.tencent.turingcam",
            "com.indoor.location",
            "com.uc.crashsdk",
            "com.tencent.mmkv",
            "net.zetetic.sqlcipher",
        }.issubset(sdk_ids), sdk_ids)

        feat_map = {f["id"]: f for f in res["features"]}
        self.assertIn("ads_shake", feat_map)
        self.assertTrue(feat_map["ads_shake"]["hasShakeSignal"])
        self.assertIn("biometric_kyc", feat_map)
        self.assertIn("payment", feat_map)

        findings = judge.evaluate(res, "android")
        by_no = {f["no"]: f for f in findings}
        self.assertIn("feature:ads_shake", by_no["5.7.10.1"]["sources"])
        self.assertIn("feature:ads_shake", by_no["5.5.3.1"]["sources"])
        self.assertIn("cn.org.ifaa.permission.USE_IFAA_MANAGER", by_no["5.7.8.1"]["sources"])
        self.assertIn("android.permission.READ_PRECISE_PHONE_STATE", by_no["5.7.3.1"]["sources"])
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))


if __name__ == "__main__":
    unittest.main()
