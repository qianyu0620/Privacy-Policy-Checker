from beta_package_analysis.evidence import (
    EvidenceItem,
    attach_evidence,
    build_evidence_chain,
    contradicts,
    insufficiency,
    map_item_type,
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


def test_map_and_chain_normalize_objects():
    chain = build_evidence_chain(Policy(), Rule(), Finding(), [{"type": "evidence", "text": "ok"}])
    assert [x.item_type for x in chain] == ["policy", "rule", "finding", "evidence"]
    assert chain[0].statement.startswith("Policy")


def test_relation_helpers():
    assert supports({"relation": "supports"})
    assert contradicts({"relation": "contradicts"})
    assert insufficiency(None)
    assert insufficiency({"relation": "pending"})
    assert insufficiency({"statement": "x", "confidence": 0.2})


def test_attach_mapping_and_object():
    chain = [EvidenceItem("policy", statement="x")]
    target = {}
    assert attach_evidence(target, chain) is target
    assert target["evidence_chain"][0]["item_type"] == "policy"
    obj = Finding()
    assert attach_evidence(obj, chain) is obj
    assert obj.evidence_chain[0]["statement"] == "x"


def test_disabled_path_exact_noop():
    target = {"sentinel": 1}
    class Exploding:
        def __iter__(self):
            raise AssertionError("must not inspect disabled input")
    chain = build_evidence_chain(Exploding(), evidence=Exploding(), enabled=False)
    assert chain == []
    assert attach_evidence(target, Exploding(), enabled=False) is target
    assert target == {"sentinel": 1}
