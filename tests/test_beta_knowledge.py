"""知识库用例（unittest）。

原来是 pytest 风格（用了 `pytest.raises` 与 `tmp_path` fixture），但项目
不依赖 pytest，`unittest discover` 会直接 ImportError。这里用
`self.assertRaises` + `tempfile.TemporaryDirectory` 等价改写，语义不变。
"""
import tempfile
import unittest
from pathlib import Path

from beta_package_analysis.knowledge import KnowledgeBase, emit_facts


class TestKnowledgeBase(unittest.TestCase):
    def test_read_only_default_and_memory(self):
        kb = KnowledgeBase()
        self.assertEqual(kb.lookup_signatures(), [])
        # 只读实例必须拒绝写入，否则「默认只读」就只是文档里的一句话
        with self.assertRaises(PermissionError):
            kb.learn(signatures=[{"name": "x", "pattern": "p"}])

    def test_upsert_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kb.sqlite"
            with KnowledgeBase(path, read_only=False) as kb:
                n = kb.upsert(signatures=[{
                    "name": "App", "kind": "apk",
                    "pattern": "package", "value": "com.x"}])
                self.assertEqual(n, 1)
            with KnowledgeBase(path) as kb:
                rows = kb.lookup_signatures(kind="apk", pattern="package")
                self.assertEqual(rows[0]["value"], "com.x")

    def test_emit_facts_does_not_persist(self):
        out = emit_facts("a", analysis={"facts": {"sdk": 35, "permissions": ["x"]}})
        self.assertEqual({x["fact_key"] for x in out}, {"sdk", "permissions"})


if __name__ == "__main__":
    unittest.main()

