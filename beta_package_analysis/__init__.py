"""Stdlib-only optional beta package analysis helpers."""
try:
    from .api import analyze_file, analyze_bytes
except ImportError:
    analyze_file = analyze_bytes = None

from .evidence import (
    EvidenceItem, build_evidence_chain, attach_evidence, map_item_type,
    supports, contradicts, insufficiency,
)

__all__ = [
    "analyze_file", "analyze_bytes", "EvidenceItem", "build_evidence_chain",
    "attach_evidence", "map_item_type", "supports", "contradicts", "insufficiency",
]
