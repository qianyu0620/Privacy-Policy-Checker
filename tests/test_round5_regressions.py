# -*- coding: utf-8 -*-
"""Round-5 & Round-6 full-audit regression tests covering all 12 verified fixes."""
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from beta_package_analysis import asn1, axml, ipa_signing, wxapkg
from privacy_compliance import dates, engine, fetch, links as links_mod, sdk as sdk_mod
from privacy_compliance.model import CONFORM, NONCONFORM, Finding
from privacy_compliance.policy import Policy, _norm, _split_sections, load_policy
from scripts import privacy_cli

REPO = Path(__file__).resolve().parents[1]


def _make_wxapkg(files_dict):
    entries = [(name.encode("utf-8"), content) for name, content in files_dict.items()]
    idx_size = 4 + sum(4 + len(n) + 8 for n, _ in entries)
    offset = 1 + 12 + 1 + idx_size
    body = b""
    table = [struct.pack(">I", len(entries))]
    for n, c in entries:
        table.append(struct.pack(">I", len(n)) + n + struct.pack(">II", offset, len(c)))
        offset += len(c)
        body += c
    idx_bytes = b"".join(table)
    return b"\xbe" + struct.pack(">III", 0, len(idx_bytes) + 1, len(body)) + b"\xed" + idx_bytes + body


def _tlv(tag, content):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(nb)]) + nb
    return bytes([tag]) + ln + content


class TestDatesRegressions(unittest.TestCase):
    def test_common_chinese_date_phrasings(self):
        rule = next(r for r in engine.load_rules("weixin") if dates.is_date_rule(r))
        cases = (
            "本政策更新日期为2026年12月1日，并于2026年12月8日生效。",
            "本政策自发布之日起生效，发布日期：2026-12-01。",
            "本政策自2026年12月01日发布之日起生效。",
            "隐私政策更新日期：2026年12月01日 生效日期：2026年12月08日",
            "【发布日期】2026年12月01日\n【生效日期】2026年12月08日",
            "2026年12月01日修订发布\n2026年12月08日施行",
        )
        for text in cases:
            with self.subTest(text=text):
                fd = dates.date_finding(rule, text, "strict")
                self.assertEqual(fd.conclusion, CONFORM, fd.process)
                self.assertTrue(all(ev in text for ev in fd.evidence), fd.evidence)

    def test_parse_date_incomplete_returns_none(self):
        self.assertIsNone(dates._parse_date("2026年12月"))
        self.assertIsNone(dates._parse_date(""))


class TestEncodingRegressions(unittest.TestCase):
    def test_load_policy_decodes_gb18030_and_utf16le(self):
        sample = "隐私政策\n我们收集您的手机号用于登录注册。"
        with tempfile.TemporaryDirectory() as td:
            p_gb = os.path.join(td, "gb.txt")
            with open(p_gb, "wb") as f:
                f.write(sample.encode("gb18030"))
            pol_gb = load_policy(p_gb)
            self.assertIn("我们收集您的手机号用于登录注册", pol_gb.full_text)

            p_u16 = os.path.join(td, "u16.txt")
            with open(p_u16, "wb") as f:
                f.write(b"\xff\xfe" + sample.encode("utf-16-le"))
            pol_u16 = load_policy(p_u16)
            self.assertIn("我们收集您的手机号用于登录注册", pol_u16.full_text)

    def test_fetch_decode_body_handles_bare_gb18030_html(self):
        raw = "<html><head><title>隐私政策</title></head><body><p>我们非常重视您的个人信息保护。</p></body></html>".encode("gb18030")
        decoded, ctype = fetch._decode_body(raw, {"Content-Type": "text/html"})
        text, title, _ = fetch._parse_html(decoded, ctype)
        self.assertEqual(title, "隐私政策")
        self.assertIn("个人信息保护", text)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_frontend_decode_text_bytes_gb18030_and_utf16(self):
        app_js = str(REPO / "webui" / "static" / "app.js")
        script = r"""
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(process.argv[1], "utf8");
const m = src.match(/function decodeTextBytes\(bytes\)\s*\{[\s\S]*?\n  \}/);
assert(m, "decodeTextBytes not found");
const decodeTextBytes = new Function("bytes", m[0].replace(/^function decodeTextBytes\(bytes\)\s*\{/, "").replace(/\}$/, ""));
// UTF-8 BOM
const utf8Bom = new Uint8Array([0xef, 0xbb, 0xbf, ...Buffer.from("隐私政策", "utf8")]);
assert.strictEqual(decodeTextBytes(utf8Bom), "隐私政策");
// UTF-16LE BOM
const u16 = Buffer.from("隐私政策", "utf16le");
const u16Bom = new Uint8Array([0xff, 0xfe, ...u16]);
assert.strictEqual(decodeTextBytes(u16Bom), "隐私政策");
// GBK bytes for "隐私" (D2 FE CB BD)
const gbk = new Uint8Array([0xd2, 0xfe, 0xcb, 0xbd]);
assert.strictEqual(decodeTextBytes(gbk), "隐私");
console.log("OK");
"""
        proc = subprocess.run(["node", "-e", script, app_js], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)


class TestPackageAndSigningRegressions(unittest.TestCase):
    def test_axml_rejects_cross_chunk_attribute_overrun(self):
        strings = ["manifest", "package", "com.evil"]
        data = b""
        offsets = []
        for s in strings:
            offsets.append(len(data))
            b = s.encode("utf-8")
            data += bytes([len(s), len(b)]) + b + b"\x00"
        hdr_size = 28
        strings_start = hdr_size + len(strings) * 4
        total = strings_start + len(data)
        pool_bytes = struct.pack("<HHIIIIII", 0x0001, hdr_size, total, len(strings), 0, 0x100, strings_start, 0) + b"".join(
            struct.pack("<I", o) for o in offsets
        ) + data
        elem = struct.pack("<HHIII", 0x0102, 16, 36, 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, 1, 0, 0, 0)
        fake_end = struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, 0)
        axml_bytes = struct.pack("<HHI", 0x0003, 8, 8 + len(pool_bytes) + len(elem) + len(fake_end)) + pool_bytes + elem + fake_end
        with self.assertRaises(axml.AxmlError):
            axml.parse(axml_bytes)

    def test_ipa_dn_preserves_comma_inside_organization(self):
        oid_c = _tlv(0x06, bytes([0x55, 0x04, 0x06]))
        oid_o = _tlv(0x06, bytes([0x55, 0x04, 0x0A]))
        oid_cn = _tlv(0x06, bytes([0x55, 0x04, 0x03]))
        name_der = _tlv(
            0x30,
            _tlv(0x31, _tlv(0x30, oid_c + _tlv(0x13, b"US")))
            + _tlv(0x31, _tlv(0x30, oid_o + _tlv(0x0C, b"Example, Inc.")))
            + _tlv(0x31, _tlv(0x30, oid_cn + _tlv(0x0C, b"Demo"))),
        )
        # Wrap minimal X.509 cert around name_der
        alg_seq = _tlv(0x30, _tlv(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])) + _tlv(0x05, b""))
        validity = _tlv(0x30, _tlv(0x17, b"240101000000Z") + _tlv(0x17, b"300101000000Z"))
        spki = _tlv(0x30, alg_seq + _tlv(0x03, b"\x00\x00"))
        tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01") + alg_seq + name_der + validity + name_der + spki)
        cert_der = _tlv(0x30, tbs + alg_seq + _tlv(0x03, b"\x00\x00"))
        info = asn1.parse_certificate(cert_der)
        self.assertEqual(info["subject"], "CN=Demo, O=Example, Inc., C=US")
        self.assertEqual(info["commonName"], "Demo")
        self.assertEqual(ipa_signing._dn_no_space(info), "C=US,O=Example, Inc.,CN=Demo")
        # Fallback string-only path also preserves comma inside O=
        self.assertEqual(
            ipa_signing._dn_no_space({"subject": "CN=Demo, O=Example, Inc., C=US"}),
            "C=US,O=Example, Inc.,CN=Demo",
        )

    def test_wxapkg_chinese_utf8_js_not_marked_encrypted(self):
        zh_js = ('const msg = "' + "个人信息保护与隐私合规检测提示文案" * 30 + '";').encode("utf-8")
        res = wxapkg.parse_wxapkg(_make_wxapkg({"app.js": zh_js}))
        self.assertFalse(res["encrypted"])

        enc_js = bytes((i * 131 + 17) & 0xFF for i in range(1024))
        res_enc = wxapkg.parse_wxapkg(_make_wxapkg({"app.js": enc_js}))
        self.assertTrue(res_enc["encrypted"])


class TestSdkLinksPolicyEngineExportRegressions(unittest.TestCase):
    def test_sdk_aliases_reject_generic_words_and_vendor_prefixes(self):
        pol = Policy(full_text="本平台通过安全的技术手段保护信息，使用阿里云服务器。Welcome to our app privacy policy.")
        for raw in ("安全 SDK", "Acme-App-SDK", "阿里云 OSS"):
            sdks = sdk_mod.parse(raw)
            cmp = sdk_mod.compare(pol, sdks)
            self.assertEqual(cmp["mentioned"], 0, (raw, cmp))

    def test_links_does_not_misclassify_first_party_policy_with_sdk_in_url(self):
        pol = Policy(full_text="本应用《隐私政策》：https://example.com/sdk-privacy/policy.html")
        items = links_mod.extract_policy_links(pol)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["role"], "app_policy")

    def test_policy_section_case_insensitive_and_evidence_owning_section(self):
        pol_case = Policy(full_text="一、第三方sdk清单\n我们接入了极光推送。", headings=["一、第三方sdk清单"])
        self.assertTrue(pol_case.has_section_about(["SDK"]))

        full = "一、总则\n详见下文说明。\n二、详细说明\n详见下文说明。\n我们收集您的手机号用于登录注册。"
        paras = [x.strip() for x in full.splitlines() if x.strip()]
        secs, heads = _split_sections(paras, False, [])
        pol_dup = Policy(full_text=full, paragraphs=paras, sections=secs, headings=heads, n_chars=len(_norm(full)))
        ev = pol_dup.evidence(["我们收集您的手机号用于登录注册"])
        self.assertTrue(ev and ev[0].startswith("二、详细说明"), ev)

    def test_engine_pair_rule_no_empty_parens_and_export_sanitizes_stamp(self):
        fa = Finding(no="5.3.1.4", conclusion=NONCONFORM, process="p", advice="a")
        fb = Finding(no="5.3.1.5", conclusion=NONCONFORM, process="p", advice="a")
        engine.apply_pair_rules([fa, fb], service_type="standard", app_type="")
        self.assertNotIn("（）", fb.process)

        self.assertEqual(privacy_cli._safe(".."), "report")
        self.assertEqual(privacy_cli._safe("///"), "report")
        rules = engine.load_rules("weixin")
        rows = [{"no": r.no, "conclusion": CONFORM, "process": "ok", "advice": "无"} for r in rules]
        with tempfile.TemporaryDirectory() as td:
            out_dir = os.path.join(td, "out")
            res = privacy_cli.cmd_export({
                "platform": "weixin",
                "productName": "演示产品",
                "stamp": "../../escape/2026",
                "outDir": out_dir,
                "rows": rows,
            })
            self.assertTrue(res["ok"])
            out_real = os.path.realpath(out_dir)
            self.assertTrue(os.path.realpath(res["docx"]["path"]).startswith(out_real + os.sep))
            self.assertTrue(os.path.realpath(res["xlsx"]["path"]).startswith(out_real + os.sep))


if __name__ == "__main__":
    unittest.main()
