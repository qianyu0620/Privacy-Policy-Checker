import pytest
from beta_package_analysis.knowledge import KnowledgeBase, emit_facts

def test_read_only_default_and_memory():
    kb = KnowledgeBase(); assert kb.lookup_signatures() == []
    with pytest.raises(PermissionError): kb.learn(signatures=[{"name":"x","pattern":"p"}])

def test_upsert_lookup(tmp_path):
    path = tmp_path / "kb.sqlite"
    with KnowledgeBase(path, read_only=False) as kb:
        assert kb.upsert(signatures=[{"name":"App","kind":"apk","pattern":"package","value":"com.x"}]) == 1
    with KnowledgeBase(path) as kb:
        rows = kb.lookup_signatures(kind="apk", pattern="package"); assert rows[0]["value"] == "com.x"

def test_emit_facts_does_not_persist():
    out = emit_facts("a", analysis={"facts":{"sdk":35,"permissions":["x"]}})
    assert {x["fact_key"] for x in out} == {"sdk", "permissions"}
