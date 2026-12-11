"""Beta 包解析的基础用例（unittest）。

原来这里是 pytest 风格，而项目没有依赖 pytest（requirements.txt 只有
python-docx / openpyxl / lxml），README 也只写了 `python -m unittest`，
所以 `unittest discover` 一走到这里就 ImportError、把整轮回归带崩。
改成 unittest 后与 tests/beta/ 下其余用例口径一致。
"""
import io
import unittest
import zipfile

from beta_package_analysis.api import analyze_bytes


class TestPackageAnalysis(unittest.TestCase):
    def test_apk_zip(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            # 必须带 AndroidManifest.xml：解析器按内容判格式，
            # 只有 classes.dex 的 zip 现在会被判成 zip 而不是 apk。
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
            z.writestr("classes.dex", b"dex\n035\x00hello world")
        r = analyze_bytes(b.getvalue())
        self.assertEqual(r["format"], "apk")
        self.assertIn("classes.dex", r["entries"])

    def test_wx(self):
        r = analyze_bytes(b"\xbe\xb2\x00\x00" + b"x" * 20)
        self.assertEqual(r["format"], "wxapkg")

    def test_zip_without_manifest_is_not_apk(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("classes.dex", b"dex\n035\x00hello world")
        r = analyze_bytes(b.getvalue())
        self.assertEqual(r["format"], "zip")
        self.assertTrue(r.get("error"))


if __name__ == "__main__":
    unittest.main()
