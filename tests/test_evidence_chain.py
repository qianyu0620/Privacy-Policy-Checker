"""证据链用例（unittest）。

原来用 pytest 的裸 `assert` 与函数式写法，而项目不依赖 pytest，
`unittest discover` 会 ImportError 把整轮回归带崩。改成 unittest 后
与 tests/beta/ 下其余用例口径一致，断言内容一字未改。
"""
import unittest

from beta_package_analysis.evidence import (
    EvidenceItem,
    attach_evidence,
    build_evidence_chain,
    contradicts,
    insufficiency,
    supports,
)


class Policy:
    type = "policy_item"
    text = "Policy discloses collection purpose"


class Rule:
    kind = "rule"
    statement = "Must disclose purpose"


class Finding:
    item_type = "finding"
    process = "Policy discloses collection purpose"


class TestEvidenceChain(unittest.TestCase):
    def test_map_and_chain_normalize_objects(self):
        chain = build_evidence_chain(
            Policy(), Rule(), Finding(), [{"type": "evidence", "text": "ok"}])
        self.assertEqual([x.item_type for x in chain],
                         ["policy", "rule", "finding", "evidence"])
        self.assertTrue(chain[0].statement.startswith("Policy"))

    def test_relation_helpers(self):
        self.assertTrue(supports({"relation": "supports"}))
        self.assertTrue(contradicts({"relation": "contradicts"}))
        self.assertTrue(insufficiency(None))
        self.assertTrue(insufficiency({"relation": "pending"}))
        self.assertTrue(insufficiency({"statement": "x", "confidence": 0.2}))

    def test_attach_mapping_and_object(self):
        chain = [EvidenceItem("policy", statement="x")]
        target = {}
        self.assertIs(attach_evidence(target, chain), target)
        self.assertEqual(target["evidence_chain"][0]["item_type"], "policy")
        obj = Finding()
        self.assertIs(attach_evidence(obj, chain), obj)
        self.assertEqual(obj.evidence_chain[0]["statement"], "x")

    def test_disabled_path_exact_noop(self):
        target = {"sentinel": 1}

        class Exploding:
            def __iter__(self):
                raise AssertionError("must not inspect disabled input")

        # 关闭时连「碰一下入参」都不允许：入参一旦被迭代就会抛，等价于原断言
        chain = build_evidence_chain(
            Exploding(), evidence=Exploding(), enabled=False)
        self.assertEqual(chain, [])
        self.assertIs(attach_evidence(target, Exploding(), enabled=False), target)
        self.assertEqual(target, {"sentinel": 1})


if __name__ == "__main__":
    unittest.main()
