import io
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from beta_package_analysis.api import analyze_bytes, analyze_file
from beta_package_analysis.config import enabled
from beta_package_analysis.evidence import build_evidence_chain
from beta_package_analysis.limits import MAX_FILE_SIZE, check_size
from beta_package_analysis.safety import safe_name


class BetaRegressionTests(unittest.TestCase):
    def test_feature_off_is_exact_noop_for_evidence(self):
        class Exploding:
            def __iter__(self):
                raise AssertionError("disabled path inspected input")
        target = {"legacy": True}
        self.assertEqual(build_evidence_chain(Exploding(), Exploding(), Exploding(), enabled=False), [])
        self.assertEqual(target, {"legacy": True})

    def test_gate_defaults_off_and_parses_only_explicit_truthy_values(self):
        for value in (None, "", "0", "false", "off", 0, False):
            self.assertFalse(enabled(value))
        for value in ("1", "true", "yes", "on", 1, True):
            self.assertTrue(enabled(value))

    def test_parser_limits_reject_oversized_input_before_parse(self):
        with self.assertRaises(ValueError):
            check_size(MAX_FILE_SIZE + 1)
        with self.assertRaises(ValueError):
            analyze_bytes(b"x" * (MAX_FILE_SIZE + 1))

    def test_path_parser_rejects_directories_and_enforces_file_limit(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises((IsADirectoryError, ValueError)):
                analyze_file(td)
            p = Path(td) / "large.bin"
            with p.open("wb") as f:
                f.truncate(MAX_FILE_SIZE + 1)
            with self.assertRaises(ValueError):
                analyze_file(p)

    def test_archive_path_safety_blocks_posix_windows_and_nul_names(self):
        for name in ("/etc/passwd", "../secret", "a/../../secret", r"C:\\secret", "a\\..\\secret", "a\x00b"):
            self.assertFalse(safe_name(name), name)
        self.assertTrue(safe_name("assets/app.js"))

    def test_zip_parser_skips_unsafe_names(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            # 必须真的带 AndroidManifest.xml：解析器现在按内容判格式，
            # 不带它的普通 zip 会回 format="zip" 而不是被硬当 APK 解。
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
            z.writestr("../escape", b"x")
            z.writestr("ok.txt", b"x")
        result = analyze_bytes(data.getvalue())
        self.assertNotIn("../escape", result["entries"])
        self.assertIn("ok.txt", result["entries"])

    def test_plain_zip_is_not_treated_as_apk(self):
        """没有 Manifest 的 zip 不是安装包，不能被当成 APK 出一堆事实。"""
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("ok.txt", b"x")
        result = analyze_bytes(data.getvalue())
        self.assertEqual(result["format"], "zip")
        self.assertNotIn("entries", result)
        self.assertTrue(result.get("error"))


if __name__ == "__main__":
    unittest.main()
