# -*- coding: utf-8 -*-
"""v2.6 性能优化与零拷贝流式内存回归测试（全部为合成匿名载荷）。"""
from __future__ import annotations

import io
import struct
import sys
import unittest
import zipfile

from beta_package_analysis import api, dex_graph
from scripts import privacy_cli
from tests.beta.test_shell_piercing_and_superapp_streaming import _build_axml_with_meta
from webui import server as webui_server


def _uleb(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_synthetic_dex(
    strings: list[str],
    types: list[str],
    fields: list[tuple[int, int, int]],
    methods: list[tuple[int, int, int]],
    classes: list[dict],
    *,
    sort_strings: bool = True,
) -> bytes:
    """构建最小合法 DEX，支持 sget-object/const-string/const-string-jumbo/invoke/父类/无序字符串表。"""
    if sort_strings:
        old_strings = list(strings)
        order = sorted(range(len(old_strings)), key=lambda i: old_strings[i])
        remap = {old_i: new_i for new_i, old_i in enumerate(order)}
        strings = [old_strings[i] for i in order]
        # Note: caller passes indices referring to final order when sort_strings=False,
        # or we remap string indices inside types/fields/methods/insns below.
    else:
        remap = {i: i for i in range(len(strings))}

    # Remap type descriptor string indices? Caller can pass names directly in _build_rich_dex below.
    header_size = 0x70
    str_ids_off = header_size
    type_ids_off = str_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    field_ids_off = proto_ids_off
    method_ids_off = field_ids_off + len(fields) * 8
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + len(classes) * 32

    data = bytearray()
    str_offs: list[int] = []
    for s in strings:
        str_offs.append(data_off + len(data))
        b = s.encode("utf-8")
        data += _uleb(len(s)) + b + b"\x00"

    while len(data) % 4:
        data.append(0)

    class_data_offs: list[int] = []
    for cls in classes:
        code_offs: list[tuple[int, int]] = []
        for midx, insns_units in cls.get("direct_methods", []):
            if insns_units is None:
                code_offs.append((midx, 0))
                continue
            while len(data) % 4:
                data.append(0)
            coff = data_off + len(data)
            insns_bytes = struct.pack(f"<{len(insns_units)}H", *insns_units)
            # registers=4, ins=1, outs=2, tries=0, debug_off=0, insns_size
            data += struct.pack("<HHHHII", 4, 1, 2, 0, 0, len(insns_units))
            data += insns_bytes
            code_offs.append((midx, coff))
        code_offs.sort(key=lambda kv: kv[0])
        class_data_offs.append(data_off + len(data))
        data += _uleb(0)  # static_fields
        data += _uleb(0)  # instance_fields
        data += _uleb(len(code_offs))  # direct_methods
        data += _uleb(0)  # virtual_methods
        prev = 0
        for midx, coff in code_offs:
            data += _uleb(midx - prev) + _uleb(0x1) + _uleb(coff)
            prev = midx

    buf = bytearray(data_off)
    buf[0:8] = b"dex\n035\x00"
    total_size = data_off + len(data)
    struct.pack_into("<I", buf, 0x20, total_size)
    struct.pack_into("<I", buf, 0x24, header_size)
    struct.pack_into("<I", buf, 0x28, 0x12345678)
    struct.pack_into("<II", buf, 0x38, len(strings), str_ids_off)
    struct.pack_into("<II", buf, 0x40, len(types), type_ids_off)
    struct.pack_into("<II", buf, 0x48, 0, proto_ids_off)
    struct.pack_into("<II", buf, 0x50, len(fields), field_ids_off)
    struct.pack_into("<II", buf, 0x58, len(methods), method_ids_off)
    struct.pack_into("<II", buf, 0x60, len(classes), class_defs_off)
    struct.pack_into("<II", buf, 0x68, len(data), data_off)

    for i, off in enumerate(str_offs):
        struct.pack_into("<I", buf, str_ids_off + i * 4, off)
    for i, sidx in enumerate(types):
        struct.pack_into("<I", buf, type_ids_off + i * 4, remap[sidx])
    for i, (ci, ti, ni) in enumerate(fields):
        struct.pack_into("<HHI", buf, field_ids_off + i * 8, ci, ti, remap[ni])
    for i, (ci, pi, ni) in enumerate(methods):
        struct.pack_into("<HHI", buf, method_ids_off + i * 8, ci, pi, remap[ni])
    for i, cls in enumerate(classes):
        struct.pack_into(
            "<IIIIIIII",
            buf,
            class_defs_off + i * 32,
            cls["class_idx"],
            0x1,
            cls.get("super_idx", 0xFFFFFFFF),
            0,
            0xFFFFFFFF,
            0,
            class_data_offs[i],
            0,
        )
    return bytes(buf) + bytes(data)


def _dex_from_symbolic(
    classes_spec: list[dict],
    *,
    unsorted_strings: bool = False,
) -> bytes:
    """便捷符号化 DEX 构建器：自动汇总 string_ids / type_ids / field_ids / method_ids。"""
    str_list: list[str] = []
    str_set: set[str] = set()

    def add_s(s: str) -> int:
        if s not in str_set:
            str_set.add(s)
            str_list.append(s)
        return str_list.index(s)

    types_list: list[str] = []
    fields_list: list[tuple[str, str]] = []
    methods_list: list[tuple[str, str]] = []

    def add_t(desc: str) -> int:
        if desc not in types_list:
            types_list.append(desc)
        add_s(desc)
        return types_list.index(desc)

    def add_f(c_desc: str, fname: str) -> int:
        add_t(c_desc)
        add_s(fname)
        key = (c_desc, fname)
        if key not in fields_list:
            fields_list.append(key)
        return fields_list.index(key)

    def add_m(c_desc: str, mname: str) -> int:
        add_t(c_desc)
        add_s(mname)
        key = (c_desc, mname)
        if key not in methods_list:
            methods_list.append(key)
        return methods_list.index(key)

    # First pass: register all symbols
    for cls in classes_spec:
        add_t(cls["name"])
        if cls.get("super"):
            add_t(cls["super"])
        for m in cls.get("methods", []):
            add_m(cls["name"], m["name"])
            for op in m.get("ops", []):
                kind = op[0]
                if kind == "invoke":
                    add_m(op[1], op[2])
                elif kind == "sget":
                    add_f(op[1], op[2])
                elif kind in ("str", "str_jumbo"):
                    add_s(op[1])

    if unsorted_strings:
        # Deliberately reverse to break lexicographical sorting
        str_list.reverse()
    else:
        str_list.sort()
    s_idx = {s: i for i, s in enumerate(str_list)}

    types_idx = [s_idx[t] for t in types_list]
    t_idx = {t: i for i, t in enumerate(types_list)}
    fields_idx = [(t_idx[c], 0, s_idx[fn]) for c, fn in fields_list]
    f_idx = {kv: i for i, kv in enumerate(fields_list)}
    methods_idx = [(t_idx[c], 0, s_idx[mn]) for c, mn in methods_list]
    m_idx = {kv: i for i, kv in enumerate(methods_list)}

    classes_raw = []
    for cls in classes_spec:
        dm = []
        for m in cls.get("methods", []):
            midx = m_idx[(cls["name"], m["name"])]
            units: list[int] = []
            for op in m.get("ops", []):
                kind = op[0]
                if kind == "invoke":
                    tgt = m_idx[(op[1], op[2])]
                    units.extend([0x0071, tgt, 0x0000])
                elif kind == "sget":
                    fidx = f_idx[(op[1], op[2])]
                    units.extend([0x0062, fidx])
                elif kind == "str":
                    si = s_idx[op[1]]
                    units.extend([0x001A, si])
                elif kind == "str_jumbo":
                    si = s_idx[op[1]]
                    units.extend([0x001B, si & 0xFFFF, (si >> 16) & 0xFFFF])
                elif kind == "raw":
                    units.extend(op[1])
            units.append(0x000E)  # return-void
            dm.append((midx, units))
        classes_raw.append({
            "class_idx": t_idx[cls["name"]],
            "super_idx": t_idx[cls["super"]] if cls.get("super") else 0xFFFFFFFF,
            "direct_methods": dm,
        })

    return _build_synthetic_dex(str_list, types_idx, fields_idx, methods_idx, classes_raw, sort_strings=False)


class _DummyHandler:
    """复用 WebUI 请求处理器的 _read_exact 方法做单元测试。"""

    _read_exact = webui_server.Handler._read_exact  # noqa: SLF001

    def __init__(self, rfile):
        self.rfile = rfile


class _NoReadintoStream:
    """模拟没有 readinto 方法的流对象，验证回退分支。"""

    def __init__(self, payload: bytes):
        self._buf = io.BytesIO(payload)

    def read(self, n=-1):
        return self._buf.read(n)


class _ShortChunkStream:
    """模拟短读场景：每次 readinto 只返回一部分字节。"""

    def __init__(self, payload: bytes, step: int = 7):
        self._payload = payload
        self._pos = 0
        self._step = step

    def readinto(self, b):
        if self._pos >= len(self._payload):
            return 0
        n = min(self._step, len(b), len(self._payload) - self._pos)
        b[:n] = self._payload[self._pos:self._pos + n]
        self._pos += n
        return n


class V26PerfAndStreamingMemoryTests(unittest.TestCase):
    def test_memview_reader_seek_read_readinto_and_close(self):
        buf = bytearray(b"0123456789abcdef")
        mv = memoryview(buf)
        r = api._MemViewReader(mv)  # noqa: SLF001
        self.assertTrue(r.readable())
        self.assertTrue(r.seekable())
        self.assertEqual(r.read(4), b"0123")
        self.assertEqual(r.tell(), 4)
        dst = bytearray(5)
        n = r.readinto(dst)
        self.assertEqual(n, 5)
        self.assertEqual(bytes(dst), b"45678")
        self.assertEqual(r.seek(-3, io.SEEK_END), 13)
        self.assertEqual(r.read(), b"def")
        self.assertEqual(r.read(4), b"")
        self.assertEqual(r.readinto(dst), 0)
        with self.assertRaises(ValueError):
            r.seek(-1, io.SEEK_SET)
        with self.assertRaises(ValueError):
            r.seek(0, 99)
        r.close()
        with self.assertRaises(ValueError):
            r.read(1)
        mv.release()
        buf.clear()
        self.assertEqual(len(buf), 0)

    def test_parse_bytes_accepts_bytearray_and_memoryview_and_releases_buffer(self):
        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _build_axml_with_meta("com.demo.zc", "com.demo.zc.App"))
            zf.writestr("classes.dex", _dex_from_symbolic([
                {"name": "Lcom/demo/zc/App;", "methods": [
                    {"name": "init", "ops": [("invoke", "Landroid/telephony/TelephonyManager;", "getDeviceId")]},
                ]},
            ]))
        raw_apk = bytearray(apk_buf.getvalue())
        res = api.parse_bytes(raw_apk, "zc.apk")
        self.assertEqual(res["format"], "apk")
        self.assertEqual(res["manifest"]["package"], "com.demo.zc")
        # Zero-copy view must be completely released so bytearray.clear() never raises BufferError
        raw_apk.clear()
        self.assertEqual(len(raw_apk), 0)

        # memoryview input
        raw_mv_buf = bytearray(apk_buf.getvalue())
        caller_mv = memoryview(raw_mv_buf)
        res_mv = api.parse_bytes(caller_mv, "zc_mv.apk")
        self.assertEqual(res_mv["format"], "apk")
        # Caller's own memoryview remains valid
        self.assertEqual(bytes(caller_mv[:4]), b"PK\x03\x04")
        caller_mv.release()
        raw_mv_buf.clear()

        # Non-1D memoryview rejected cleanly
        arr_2d = memoryview(bytearray(4)).cast("H", (2, 1)) if sys.version_info >= (3, 12) else None
        if arr_2d is not None:
            with self.assertRaises(ValueError):
                api.parse_bytes(arr_2d, "bad.bin")
            arr_2d.release()

        # IPA via bytearray
        ipa_buf = io.BytesIO()
        with zipfile.ZipFile(ipa_buf, "w") as zf:
            zf.writestr(
                "Payload/Demo.app/Info.plist",
                b'<?xml version="1.0"?><plist version="1.0"><dict>'
                b'<key>CFBundleIdentifier</key><string>com.demo.zc.ios</string>'
                b'</dict></plist>',
            )
        ipa_ba = bytearray(ipa_buf.getvalue())
        self.assertEqual(api.parse_bytes(ipa_ba, "zc.ipa")["format"], "ipa")
        ipa_ba.clear()

        # Corrupt Flutter NOTICES.Z should degrade cleanly without raising TypeError from nested ZIP_ERRORS
        corrupt_flutter = io.BytesIO()
        with zipfile.ZipFile(corrupt_flutter, "w") as zf:
            zf.writestr("AndroidManifest.xml", _build_axml_with_meta("com.demo.flt", "com.demo.flt.App"))
            zf.writestr("assets/flutter_assets/NOTICES.Z", b"not-valid-gzip")
        self.assertEqual(api.parse_bytes(corrupt_flutter.getvalue(), "flt.apk")["format"], "apk")

        # HAP via bytearray
        hap_buf = io.BytesIO()
        with zipfile.ZipFile(hap_buf, "w") as zf:
            zf.writestr("module.json", b'{"app":{"bundleName":"com.demo.zc.hap"},"module":{"name":"entry"}}')
        hap_ba = bytearray(hap_buf.getvalue())
        self.assertEqual(api.parse_bytes(hap_ba, "zc.hap")["format"], "hap")
        hap_ba.clear()

    def test_read_exact_bytearray_modes_and_release_raw(self):
        payload = b"abcdefghijklmnopqrstuvwxyz" * 5
        h_full = _DummyHandler(_ShortChunkStream(payload, step=11))
        out = h_full._read_exact(len(payload), as_bytearray=True)  # noqa: SLF001
        self.assertIsInstance(out, bytearray)
        self.assertEqual(bytes(out), payload)

        h_short = _DummyHandler(_ShortChunkStream(payload[:10], step=4))
        short_out = h_short._read_exact(50, as_bytearray=True)  # noqa: SLF001
        self.assertEqual(bytes(short_out), payload[:10])

        h_fallback = _DummyHandler(_NoReadintoStream(payload))
        fb_out = h_fallback._read_exact(len(payload), as_bytearray=True)  # noqa: SLF001
        self.assertEqual(bytes(fb_out), payload)

        h_bytes = _DummyHandler(_NoReadintoStream(payload))
        b_out = h_bytes._read_exact(12)  # noqa: SLF001
        self.assertIsInstance(b_out, bytes)
        self.assertEqual(b_out, payload[:12])

        # cmd_artifact_parse with release_raw=True clears caller bytearray
        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _build_axml_with_meta("com.demo.rel", "com.demo.rel.App"))
            zf.writestr("classes.dex", _dex_from_symbolic([
                {"name": "Lcom/demo/rel/App;", "methods": [{"name": "a", "ops": []}]},
            ]))
        ba = bytearray(apk_buf.getvalue())
        res = privacy_cli.cmd_artifact_parse({"name": "rel.apk", "platform": "android"}, raw=ba, release_raw=True)
        self.assertTrue(res["ok"])
        self.assertEqual(len(ba), 0)

    def test_dex_graph_all_sensitive_fields_watch_strings_and_gates(self):
        dex_bytes = _dex_from_symbolic([
            {
                "name": "Lcom/demo/probe/Probe;",
                "super": "Lcom/bytedance/sdk/openadsdk/TTCustomController;",
                "methods": [
                    {
                        "name": "readFields",
                        "ops": [
                            ("sget", "Landroid/os/Build;", "SERIAL"),
                            ("sget", "Landroid/provider/MediaStore$Images$Media;", "EXTERNAL_CONTENT_URI"),
                            ("sget", "Landroid/provider/ContactsContract$Contacts;", "CONTENT_URI"),
                            ("sget", "Landroid/provider/CallLog$Calls;", "CONTENT_URI"),
                        ],
                    },
                    {
                        "name": "readStrings",
                        "ops": [
                            ("str", "android_id"),
                            ("invoke", "Landroid/provider/Settings$Secure;", "getString"),
                            ("str", "device_name"),
                            ("str", "content://sms"),
                            ("invoke", "Landroid/content/ContentResolver;", "query"),
                            ("str_jumbo", "sh -c pm list packages"),
                            ("invoke", "Ljava/lang/Runtime;", "exec"),
                            ("str", "cat /sys/class/net/wlan0/address"),
                            ("invoke", "Ljava/io/FileInputStream;", "<init>"),
                        ],
                    },
                    {
                        "name": "gates",
                        "ops": [
                            # TTAdSdk trigger satisfied by TTCustomController subclass above
                            ("invoke", "Lcom/bytedance/sdk/openadsdk/TTAdSdk;", "init"),
                            # AMap trigger satisfied via reflection on updatePrivacyShow/updatePrivacyAgree
                            ("invoke", "Lcom/amap/api/location/AMapLocationClient;", "startLocation"),
                            ("str", "updatePrivacyShow"),
                            ("str", "updatePrivacyAgree"),
                            ("invoke", "Ljava/lang/Class;", "getMethod"),
                            # Baidu trigger satisfied by package-prefix alt call
                            ("invoke", "Lcom/baidu/location/LocationClient;", "start"),
                            ("invoke", "Lcom/baidu/location/Helper;", "setAgreePrivacy"),
                            # Umeng trigger missing preInit
                            ("invoke", "Lcom/umeng/commonsdk/UMConfigure;", "init"),
                        ],
                    },
                ],
            }
        ])
        res = dex_graph.analyze_dex_bytes(dex_bytes, dex_name="classes.dex")
        self.assertEqual(res["error"], "")
        apis = {c["api"] for c in res["callChains"]}
        self.assertIn("Build.SERIAL", apis)
        self.assertIn("MediaStore$Images$Media.EXTERNAL_CONTENT_URI", apis)
        self.assertIn("ContactsContract$Contacts.CONTENT_URI", apis)
        self.assertIn("CallLog$Calls.CONTENT_URI", apis)
        self.assertIn("Settings$Secure.getString(android_id)", apis)
        self.assertIn("Settings$Secure.getString(device_name)", apis)
        self.assertIn("ContentResolver.query(sms)", apis)
        self.assertIn("Runtime.exec(pm list packages)", apis)
        self.assertIn("FileInputStream.<init>(wlan0/address)", apis)

        gates = {g["sdkId"]: g for g in res["sdkComplianceGates"]}
        self.assertEqual(gates["com.bytedance.openadsdk"]["status"], "present")
        self.assertEqual(gates["com.amap.api"]["status"], "present")
        self.assertEqual(gates["com.baidu.map"]["status"], "present")
        self.assertEqual(gates["com.umeng"]["status"], "missing")

    def test_dex_graph_unsorted_strings_fallback_and_malformed_code_item_fuzz(self):
        dex_bytes = _dex_from_symbolic(
            [
                {
                    "name": "Lcom/demo/unsorted/U;",
                    "methods": [
                        {
                            "name": "m",
                            "ops": [
                                ("sget", "Landroid/os/Build;", "SERIAL"),
                                ("str", "android_id"),
                                ("invoke", "Landroid/provider/Settings$Secure;", "getString"),
                                # Packed-switch / sparse-switch / fill-array-data / truncated tail
                                ("raw", [0x0100, 0x0001, 0x0000, 0x0000, 0x0000, 0x0000]),
                                ("raw", [0x0200, 0x0001, 0x0000, 0x0000, 0x0000, 0x0000]),
                                ("raw", [0x0300, 0x0001, 0x0002, 0x0000, 0x0102]),
                            ],
                        }
                    ],
                }
            ],
            unsorted_strings=True,
        )
        res = dex_graph.analyze_dex_bytes(dex_bytes, dex_name="unsorted.dex")
        self.assertEqual(res["error"], "")
        apis = {c["api"] for c in res["callChains"]}
        self.assertIn("Build.SERIAL", apis)
        self.assertIn("Settings$Secure.getString(android_id)", apis)

        # Odd-offset / truncated code_item slice should never crash
        buf = bytearray(dex_bytes)
        odd_off = len(buf)
        buf.append(0x00)  # force odd offset
        buf += struct.pack("<HHHHII", 2, 0, 0, 0, 0, 2) + struct.pack("<HH", 0x001A, 0x0000)
        reader = dex_graph._DexReader(bytes(buf))  # noqa: SLF001
        c, f, s, used = dex_graph._walk_code_item(reader, odd_off + 1, 100, {}, {})  # noqa: SLF001
        self.assertEqual(c, [])
        self.assertEqual(f, [])
        self.assertEqual(s, [])
        self.assertEqual(used, 2)


if __name__ == "__main__":
    unittest.main()
