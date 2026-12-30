# -*- coding: utf-8 -*-
"""v2.8 微信小程序（WXAPKG）深度解析升级回归测试（100% 合成数据）。"""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from beta_package_analysis import _aes, judge, wxapkg
from beta_package_analysis.api import parse_bytes, parse_file

DEMO_WXID = "wx0000000000000000"


def _build_plain_wxapkg(files: dict[str, bytes]) -> bytes:
    """构造标准明文 wxapkg 字节串。"""
    index_parts = [struct.pack(">I", len(files))]
    body_parts = []
    # 先计算索引区长度
    names = list(files.keys())
    idx_len = 4
    for nm in names:
        nb = nm.encode("utf-8")
        idx_len += 4 + len(nb) + 8
    offset = 14 + idx_len
    for nm in names:
        nb = nm.encode("utf-8")
        data = files[nm]
        index_parts.append(struct.pack(">I", len(nb)) + nb + struct.pack(">II", offset, len(data)))
        body_parts.append(data)
        offset += len(data)
    index_blob = b"".join(index_parts)
    body_blob = b"".join(body_parts)
    header = struct.pack(">BIIIB", 0xBE, 0, len(index_blob), len(body_blob), 0xED)
    return header + index_blob + body_blob


def _encrypt_v1mmwx_real(plain: bytes, wxid: str) -> bytes:
    """模拟真实 PC/macOS 微信 V1MMWX：plain[:1023] + 0x01 PKCS#7 填充 → AES-256-CBC，plain[1023:] → XOR。"""
    assert len(plain) >= 1024
    dk = hashlib.pbkdf2_hmac("sha1", wxid.encode("utf-8"), b"saltiest", 1000, 32)
    padded_hdr = plain[:1023] + b"\x01"
    enc_hdr = _aes.aes256_cbc_encrypt_raw(padded_hdr, dk, b"the iv: 16 bytes")
    xor_key = ord(wxid[-2])
    xor_tbl = bytes(i ^ xor_key for i in range(256))
    return b"V1MMWX" + enc_hdr + plain[1023:].translate(xor_tbl)


def _encrypt_v1mmwx_legacy(plain: bytes, wxid: str) -> bytes:
    """模拟旧版无填充 1024 字节合成 V1MMWX 测试包。"""
    assert len(plain) >= 1024
    dk = hashlib.pbkdf2_hmac("sha1", wxid.encode("utf-8"), b"saltiest", 1000, 32)
    enc_hdr = _aes.aes256_cbc_encrypt_raw(plain[:1024], dk, b"the iv: 16 bytes")
    xor_key = ord(wxid[-2])
    xor_tbl = bytes(i ^ xor_key for i in range(256))
    return b"V1MMWX" + enc_hdr + plain[1024:].translate(xor_tbl)


class V28WxapkgDeepUpgradeTests(unittest.TestCase):
    def test_decrypt_v1mmwx_supports_both_real_1023_and_legacy_1024(self):
        cfg = json.dumps({"pages": ["pages/index/index"], "requiredPrivateInfos": []}).encode("utf-8")
        # 构造大于 2KB 的包，确保文件表/内容跨越 1023 字节边界
        big_js = ("var a = 1; wx.getFuzzyLocation({type:'wgs84'}); // " + ("x" * 1600)).encode("utf-8")
        plain = _build_plain_wxapkg({
            "/app-config.json": cfg,
            "/app-service.js": big_js,
            "/page-frame.js": b"// frame " + b"y" * 400,
        })
        self.assertGreater(len(plain), 2048)

        real_enc = _encrypt_v1mmwx_real(plain, DEMO_WXID)
        r_real = wxapkg.parse_wxapkg(real_enc, wxid=DEMO_WXID)
        self.assertEqual(r_real.get("error"), "")
        self.assertTrue(r_real["decrypted"])
        self.assertEqual(r_real["appId"], DEMO_WXID)
        self.assertEqual(r_real["fileCount"], 3)
        self.assertTrue(r_real["appSize"])
        self.assertIn("wx.getFuzzyLocation", {c["api"] for c in r_real["capabilities"]})

        legacy_enc = _encrypt_v1mmwx_legacy(plain, DEMO_WXID)
        r_leg = wxapkg.parse_wxapkg(legacy_enc, wxid=DEMO_WXID)
        self.assertEqual(r_leg.get("error"), "")
        self.assertTrue(r_leg["decrypted"])
        self.assertEqual(r_leg["fileCount"], 3)

    def test_compiled_wxml_aliased_apis_plugins_and_judge_clues(self):
        app_cfg = {
            "pages": ["pages/index/index"],
            "requiredPrivateInfos": [],
            "requiredBackgroundModes": ["location"],
            "embeddedAppIdList": ["wx1111111111111111"],
            "permission": {"scope.userLocation": {"desc": "定位"}},
            "plugins": {
                "tencentvideo": {"provider": "wxa75efa648b60994b", "version": "2.4.1"},
            },
            "renderer": {"default": "skyline"},
        }
        js = (
            "var __uniConfig={};"
            "function f(e){"
            "e.getLocation({type:'gcj02'});"
            "wx['setClipboardData']({data:'abc'});"
            "t.chooseLicensePlate({});"
            "wx.openCustomerServiceChat({});"
            "wx.cloud.callFunction({name:'hello'});"
            "require('sentry-miniapp');"
            "}"
        ).encode("utf-8")
        html = (
            '<button open-type="getRealtimePhoneNumber" bindgetrealtimephonenumber="onPhone"></button>'
            '<button open-type="contact"></button>'
            '<button open-type="agreePrivacyAuthorization"></button>'
            '<web-view src="https://example.com"></web-view>'
            '<ad unit-id="demo"></ad>'
            '<live-pusher url="rtmp://example.com/live"></live-pusher>'
        ).encode("utf-8")
        plain = _build_plain_wxapkg({
            "/app-config.json": json.dumps(app_cfg, ensure_ascii=False).encode("utf-8"),
            "/app-service.js": js,
            "/pages/index/index.html": html,
        })
        res = wxapkg.parse_wxapkg(plain)
        self.assertEqual(res.get("error"), "")
        apis = {c["api"] for c in res["capabilities"]}
        for expected in (
            "wx.getLocation",
            "wx.setClipboardData",
            "wx.chooseLicensePlate",
            "wx.openCustomerServiceChat",
            "wx.cloud.callFunction",
            "open-type:getRealtimePhoneNumber",
            "open-type:contact",
        ):
            self.assertIn(expected, apis, f"missing {expected} in {apis}")
        self.assertTrue(res["privacyConfig"]["hasAgreeButton"])
        self.assertIn("web-view", res["wxmlComponents"])
        self.assertIn("ad", res["wxmlComponents"])
        self.assertIn("live-pusher", res["wxmlComponents"])
        self.assertIn("DCloud uni-app", res["miniappFrameworks"])
        self.assertIn("微信 Skyline", res["miniappFrameworks"])
        self.assertIn("微信云开发 CloudBase", res["miniappFrameworks"])
        self.assertEqual(res["appConfig"]["pluginsDetail"][0]["name"], "腾讯视频插件")
        self.assertTrue(res["appConfig"]["permissionDescs"][0]["vague"])

        findings = judge.evaluate(res, platform="miniapp")
        rules = {f["no"] for f in findings}
        for rno in ("5.1.3.3", "5.5.3.1", "5.3.2.2", "5.1.3.6", "5.2.4.1", "5.7.9.1"):
            self.assertIn(rno, rules, f"missing rule {rno} in {rules}")

    def test_plugin_role_suppresses_missing_policy_page_warning(self):
        plugin_pkg = _build_plain_wxapkg({
            "/plugin.json": json.dumps({"pages": {}, "renderer": {"default": "webview"}}).encode("utf-8"),
            "/appservice.js": b'definePlugin("plugin://wx2222222222222222", function(){});',
            "/pageframe.js": b"// pf",
        })
        res = wxapkg.parse_wxapkg(plugin_pkg)
        self.assertEqual(res["packageRole"], "plugin")
        self.assertEqual(res["appId"], "wx2222222222222222")
        findings = judge.evaluate(res, platform="miniapp")
        self.assertFalse(any(f["no"] == "5.1.1.3" for f in findings))

    def test_multi_subpackage_parts_zip_and_dir_with_latest_version_and_auto_wxid(self):
        main_plain = _build_plain_wxapkg({
            "/app-config.json": json.dumps({"pages": ["pages/home/index"], "requiredPrivateInfos": []}).encode("utf-8"),
            "/app-service.js": b"var home=1;" + b" " * 1200,
        })
        sub_plain = _build_plain_wxapkg({
            "/sub/app-service.js": b"wx.getFuzzyLocation({type:'wgs84'});" + b" " * 1200,
        })
        old_plain = _build_plain_wxapkg({
            "/app-config.json": json.dumps({"pages": ["pages/old/index"]}).encode("utf-8"),
            "/app-service.js": b"var old=1;" + b" " * 1200,
        })
        main_enc = _encrypt_v1mmwx_real(main_plain, DEMO_WXID)
        sub_enc = _encrypt_v1mmwx_real(sub_plain, DEMO_WXID)
        old_enc = _encrypt_v1mmwx_real(old_plain, DEMO_WXID)

        # 1) parse_bytes(parts=...) 模拟 WebUI 多选主包+分包上传
        concat = main_enc + sub_enc
        r_parts = parse_bytes(
            concat,
            name=f"{DEMO_WXID}___APP__.wxapkg 等 2 个分包",
            parts=[
                {"name": "__APP__.wxapkg", "size": len(main_enc)},
                {"name": "_sub_.wxapkg", "size": len(sub_enc)},
            ],
        )
        self.assertEqual(r_parts.get("error"), "")
        self.assertEqual(r_parts["parts"], 2)
        self.assertEqual(r_parts["appId"], DEMO_WXID)
        self.assertIn("wx.getFuzzyLocation", {c["api"] for c in r_parts["capabilities"]})

        # 2) ZIP 压缩包包含多版本目录，应自动选最新版本 2448 并推断 wxid
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(f"{DEMO_WXID}/2442/__APP__.wxapkg", old_enc)
            zf.writestr(f"{DEMO_WXID}/2448/__APP__.wxapkg", main_enc)
            zf.writestr(f"{DEMO_WXID}/2448/_sub_.wxapkg", sub_enc)
            zf.writestr("__MACOSX/._junk.wxapkg", b"junk")
        r_zip = parse_bytes(buf.getvalue(), "miniapp_bundle.zip")
        self.assertEqual(r_zip.get("error"), "")
        self.assertEqual(r_zip["parts"], 2)
        self.assertEqual(r_zip["appId"], DEMO_WXID)
        self.assertIn("pages/home/index", r_zip["appConfig"]["pages"])
        self.assertNotIn("pages/old/index", r_zip["appConfig"]["pages"])

        # 3) 目录直传 parse_file(dir)
        tmp = Path(tempfile.mkdtemp(prefix="pc-wx-dir-"))
        try:
            wx_dir = tmp / DEMO_WXID
            (wx_dir / "10").mkdir(parents=True)
            (wx_dir / "25").mkdir(parents=True)
            (wx_dir / "10" / "__APP__.wxapkg").write_bytes(old_enc)
            (wx_dir / "25" / "__APP__.wxapkg").write_bytes(main_enc)
            (wx_dir / "25" / "_sub_.wxapkg").write_bytes(sub_enc)
            r_dir = parse_file(wx_dir)
            self.assertEqual(r_dir.get("error"), "")
            self.assertEqual(r_dir["parts"], 2)
            self.assertEqual(r_dir["appId"], DEMO_WXID)
            self.assertIn("wx.getFuzzyLocation", {c["api"] for c in r_dir["capabilities"]})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        # 4) 多文件合并含非 wxapkg 文件必须拒绝
        with self.assertRaises(ValueError):
            parse_bytes(
                b"PK\x03\x04abc" + main_enc,
                name="mixed",
                parts=[{"name": "a.apk", "size": 7}, {"name": "__APP__.wxapkg", "size": len(main_enc)}],
            )

    def test_call_site_semantics_risks_call_chains_and_policy_corroboration(self):
        app_cfg = {
            "pages": ["pages/home/index"],
            "entryPagePath": "pages/home/index",
            "requiredPrivateInfos": ["getLocation"],
            "plugins": {"tencentvideo": {"provider": "wxa75efa648b60994b", "version": "2.4.1"}},
        }
        bundle_js = (
            'define("pages/home/index.js", function() {'
            '  Page({'
            '    onLoad: function() {'
            '      wx.getLocation({ type: "gcj02", isHighAccuracy: true, altitude: true, success: function(r){ wx.request({url:"https://api.example.com"}); } });'
            '      setInterval(function(){ wx.getClipboardData({}); }, 5000);'
            '      wx.chooseImage({ sourceType: ["camera"] });'
            '      wx.getUserProfile({ desc: "用于登录" });'
            '      wx.setStorageSync("session_key", "secret");'
            '      wx.navigateToMiniProgram({ appId: "wx3333333333333333", extraData: { phone: "1" } });'
            '      wx.authorize({ scope: "scope.userLocation", fail: function(){ wx.showModal({ showCancel: false, success: function(){ wx.openSetting({}); } }); } });'
            '    }'
            '  });'
            '});'
            'define("miniprogram_npm/qqmap-wx-jssdk/index.js", function() {'
            '  wx.getFuzzyLocation({ type: "wgs84" });'
            '});'
        ).encode("utf-8")
        html = b'<web-view src="https://h5.example.com"></web-view>'
        plain = _build_plain_wxapkg({
            "/app-config.json": json.dumps(app_cfg).encode("utf-8"),
            "/app-service.js": bundle_js,
            "/pages/home/index.html": html,
        })
        res = wxapkg.parse_wxapkg(plain)
        self.assertEqual(res.get("error"), "")

        cap_by_api = {c["api"]: c for c in res["capabilities"]}
        loc = cap_by_api["wx.getLocation"]
        self.assertIn("pages/home/index.js", loc["locations"])
        self.assertIn("onLoad", loc["lifecycleHooks"])
        self.assertIn("高精度GPS", loc["argHints"])
        self.assertIn("海拔高度", loc["argHints"])
        self.assertIn("wx.request", loc["dataSinks"])

        fuzzy = cap_by_api["wx.getFuzzyLocation"]
        self.assertIn("SDK:腾讯位置服务", fuzzy["owners"])

        mr = res["miniappRisks"]
        self.assertTrue(any(x["api"] == "wx.getLocation" for x in mr["earlyUngatedCalls"]))
        self.assertTrue(any(x["api"] == "wx.getClipboardData" for x in mr["pollingCalls"]))
        self.assertTrue(len(mr["forcedOpenSetting"]) >= 1)
        self.assertTrue(any(x["key"] == "session_key" and x["severity"] == "high" for x in mr["sensitiveStorageKeys"]))
        self.assertTrue(any(x["appId"] == "wx3333333333333333" and "phone" in x["sensitiveExtraKeys"] for x in mr["jsJumpTargets"]))
        self.assertTrue(any(x["desc"] == "用于登录" for x in mr["vagueAuthPrompts"]))
        self.assertTrue(any("pages/home/index.js" in c["chain"] for c in res["callChains"]))

        # 与一份仅写了粗略城市位置和相册的政策做交叉佐证
        coarse_policy = "我们仅收集您所在城市的粗略位置信息，并可能访问相册上传图片。"
        findings = judge.evaluate(res, platform="miniapp", policy=coarse_policy)
        by_no = {f["no"]: f for f in findings}
        for rno in ("5.1.2.3", "5.3.2.1", "5.1.3.1", "5.1.3.2", "5.2.3.2", "5.8.6.1", "5.5.3.1", "5.1.3.6", "5.1.3.3"):
            self.assertIn(rno, by_no, f"missing corroborated rule {rno}")
        # 未披露插件升级为倾向不符合
        self.assertEqual(by_no["5.1.3.3"]["suggested"], "倾向不符合")
        self.assertEqual(by_no["5.3.2.1"]["suggested"], "倾向不符合")
        self.assertEqual(by_no["5.8.6.1"]["suggested"], "倾向不符合")


if __name__ == "__main__":
    unittest.main()
