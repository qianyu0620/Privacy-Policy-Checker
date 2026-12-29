"""Evidence-chain primitives for optional package analysis.

The module is deliberately dependency-free and import-safe.  Callers can pass
mapping objects or light-weight objects; fields are read without requiring a
specific policy/rule/finding implementation.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable, Mapping, MutableMapping, Sequence


@dataclass
class EvidenceItem:
    """A normalized piece of evidence linked to a policy/rule/finding item."""

    item_type: str
    source: Any = None
    statement: str = ""
    relation: str = "supports"
    confidence: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _get(obj: Any, *names: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        for name in names:
            if name in obj:
                return obj[name]
    else:
        for name in names:
            if hasattr(obj, name):
                return getattr(obj, name)
    return default


def map_item_type(item: Any) -> str:
    """Map a policy/rule/finding object to a stable evidence item type."""
    explicit = _get(item, "item_type", "itemType", "type", "kind")
    if explicit:
        value = str(explicit).strip().lower().replace("-", "_").replace(" ", "_")
        aliases = {
            "policy_item": "policy",
            "policyitem": "policy",
            "rule_item": "rule",
            "ruleitem": "rule",
            "finding_item": "finding",
            "findingitem": "finding",
            "evidence_item": "evidence",
        }
        return aliases.get(value, value)
    name = type(item).__name__.lower()
    for token, mapped in (("policy", "policy"), ("rule", "rule"), ("finding", "finding"), ("evidence", "evidence")):
        if token in name:
            return mapped
    return "unknown"


def _text(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    value = _get(item, "statement", "text", "content", "process", "description", "requirement", "full_text", default="")
    return str(value or "").strip()


def supports(evidence: Any, target: Any = None) -> bool:
    """Return whether evidence positively supports the target/finding."""
    relation = str(_get(evidence, "relation", "status", "effect", default="supports")).lower()
    if relation in {"supports", "support", "supported", "confirm", "confirmed", "positive", "conform", "符合"}:
        return True
    if target is not None and _text(evidence) and _text(target):
        return _text(evidence).casefold() in _text(target).casefold() or _text(target).casefold() in _text(evidence).casefold()
    return False


def contradicts(evidence: Any, target: Any = None) -> bool:
    """Return whether evidence conflicts with the target/finding."""
    relation = str(_get(evidence, "relation", "status", "effect", default="")).lower()
    if relation in {"contradicts", "contradict", "conflicts", "negative", "nonconform", "不符合", "冲突"}:
        return True
    if target is not None and _text(evidence) and _text(target):
        return _text(evidence).casefold() != _text(target).casefold() and any(
            marker in _text(evidence).casefold() for marker in ("不", "否", "未", "没有", "contradict", "conflict")
        )
    return False


def insufficiency(evidence: Any, target: Any = None) -> bool:
    """Return whether evidence is missing or too weak to decide."""
    if evidence is None:
        return True
    relation = str(_get(evidence, "relation", "status", "effect", default="")).lower()
    if relation in {"insufficient", "unknown", "pending", "unverified", "待核实", "不足", ""}:
        return True
    statement = _text(evidence)
    if not statement:
        return True
    confidence = _get(evidence, "confidence", "score")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        return math.isnan(confidence) or confidence < 0.5
    return False


def build_evidence_chain(
    policy: Any = None,
    rule: Any = None,
    finding: Any = None,
    evidence: Iterable[Any] | None = None,
    *,
    enabled: bool = True,
) -> list[EvidenceItem]:
    """Build a normalized policy → rule → finding evidence chain.

    ``enabled=False`` is an exact no-op: no input is inspected, iterated, or
    mutated and an empty list is returned.
    """
    if not enabled:
        return []
    chain: list[EvidenceItem] = []
    for obj in (policy, rule, finding):
        if obj is None:
            continue
        chain.append(EvidenceItem(
            item_type=map_item_type(obj),
            source=map_item_type(obj),
            statement=_text(obj),
            relation=str(_get(obj, "relation", "status", "effect", default="supports")),
            confidence=_get(obj, "confidence", "score"),
        ))
    if evidence:
        for item in evidence:
            if isinstance(item, EvidenceItem):
                chain.append(item)
            else:
                chain.append(EvidenceItem(
                    item_type=map_item_type(item), source=map_item_type(item), statement=_text(item),
                    relation=str(_get(item, "relation", "status", "effect", default="supports")),
                    confidence=_get(item, "confidence", "score"),
                ))
    return chain


def attach_evidence(target: Any, chain: Sequence[EvidenceItem] | None, *, enabled: bool = True) -> Any:
    """Attach chain to a finding-like object and return it.

    Disabled mode returns the exact same object without reading or mutating it.
    """
    if not enabled:
        return target
    payload = [item.to_dict() if isinstance(item, EvidenceItem) else item for item in (chain or ())]
    if isinstance(target, MutableMapping):
        target["evidence_chain"] = payload
    else:
        try:
            setattr(target, "evidence_chain", payload)
        except Exception:
            return target
    return target
