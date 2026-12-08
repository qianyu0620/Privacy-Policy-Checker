# -*- coding: utf-8 -*-
"""隐私政策解析：把 docx / txt / pdf 文本切成可检索的小节，并做结构统计。"""
import os
import unicodedata
from array import array
import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional

# 中文小标题的常见形态，例如 "三、我们如何对外提供您的个人信息"／"（二）识别风险"
_H_NUM = re.compile(
    r"^\s*(?:[一二三四五六七八九十]+[、.．]"
    r"|（[一二三四五六七八九十]+）"
    r"|\([一二三四五六七八九十]+\)"
    r"|第[一二三四五六七八九十百]+[章节条]"
    r"|\d{1,2}[、.．]\s*\S"
    r"|[（(]\d{1,2}[)）])"
)
_SENT_SPLIT = re.compile(r"[。；;\n]")


@dataclass
class Section:
    heading: str
    text: str

    def __repr__(self):
        return "Section(%r, %d chars)" % (self.heading, len(self.text))


@dataclass
class Policy:
    path: str = ""
    name: str = ""
    full_text: str = ""
    sections: List[Section] = field(default_factory=list)
    headings: List[str] = field(default_factory=list)
    paragraphs: List[str] = field(default_factory=list)
    has_heading_styles: bool = False
    n_chars: int = 0
    wm_text: str = ""            # 水印/页眉文本，仅用于展示
    _norm: str = field(default=None, repr=False, compare=False)

    _offsets: object = field(default=None, repr=False, compare=False)

    # -- 检索工具 -------------------------------------------------------
    @property
    def norm_text(self) -> str:
        """去掉全部空白的全文。97 项 × 每项数个关键词都要用它，
        原来每次 find() 都重算一遍（12K 字 re.sub 约 15ms/次），必须先缓存。"""
        if self._norm is None:
            chars, self._offsets = [], array("I")
            for i, ch in enumerate(self.full_text):
                part = _fold(ch)
                chars.append(part)
                self._offsets.extend([i] * len(part))
            self._norm = "".join(chars)
        return self._norm

    def sentences(self) -> List[str]:
        out = []
        for s in _SENT_SPLIT.split(self.full_text):
            s = s.strip()
            if len(s) >= 6:
                out.append(s)
        return out

    def find(self, kws: List[str], window: int = 120) -> List[str]:
        """返回命中任一关键词的句子（去重、保持原文顺序），每句最多 window 字。"""
        hits, seen = [], set()
        norm = self.norm_text
        for kw in kws:
            nk = _norm(kw)
            if not nk:
                continue
            start = 0
            while True:
                i = norm.find(nk, start)
                if i < 0:
                    break
                start = i + len(nk)
                left, right = self._offsets[i], self._offsets[start - 1] + 1
                ctx = self.full_text[max(0, left-window//3):right+window].strip()
                key = ctx[:40]
                if ctx and key not in seen:
                    seen.add(key)
                    hits.append(ctx)
                if len(hits) >= 12:
                    return hits
        return hits

    def evidence(self, kws: List[str], max_items: int = 3,
                 max_chars: int = 1200, prefer_section: bool = True) -> List[str]:
        """Return complete paragraph/section evidence around keyword hits.

        A hit is mapped back to its owning paragraph; when available, the whole
        section (heading plus paragraphs) is returned, bounded by ``max_chars``.
        This avoids the old ``find`` snippets that cut sentences mid-paragraph.
        """
        wanted = [_norm(k) for k in kws if _norm(k)]
        if not wanted:
            return []
        out, seen = [], set()
        # Keep evidence finite even for policies containing repeated boilerplate.
        for section in self.sections:
            heading = (section.heading or "").strip()
            paragraphs = [p.strip() for p in section.text.split("\n") if p.strip()]
            for para in paragraphs:
                npara = _norm(para)
                if not any(k in npara for k in wanted):
                    continue
                section_body = "\n".join(([heading] if heading else []) + paragraphs).strip()
                if prefer_section and len(section_body) <= max_chars and (heading or len(paragraphs) > 1):
                    body = section_body
                else:
                    body = "\n".join(([heading] if heading else []) + [para]).strip()
                if len(body) > max_chars:
                    # Never cut a sentence in half. If the complete section is too
                    # large, fall back to the complete matching paragraph (still
                    # allowed to exceed the soft display budget).
                    body = (heading + "\n" + para).strip() if heading else para
                    # A pathological single paragraph is still returned whole;
                    # the UI wraps it and offers a native copy action.
                key = body[:80]
                if body and key not in seen:
                    seen.add(key); out.append(body)
                    if len(out) >= max_items:
                        return out
        return out

    def count(self, *kws: str) -> int:
        n = self.norm_text
        return sum(n.count(_norm(k)) for k in kws if k)

    def has_section_about(self, kws: List[str]) -> bool:
        for h in self.headings:
            if any(k in h for k in kws):
                return True
        return False

    def summary(self) -> Dict:
        return dict(name=self.name, chars=self.n_chars,
                    sections=len(self.sections), headings=len(self.headings),
                    paragraphs=len(self.paragraphs),
                    has_heading_styles=self.has_heading_styles)


def _fold(ch: str) -> str:
    if ch.isspace() or ch in "\u200b\ufeff\u00ad":
        return ""
    return unicodedata.normalize("NFKC", ch).casefold() if ord(ch) < 128 or ord(ch) >= 0xff00 else ch


def _norm(s: str) -> str:
    return "".join(_fold(ch) for ch in (s or ""))


# ---------------------------------------------------------------------------
# 读取各种格式
# ---------------------------------------------------------------------------

def load_policy(path: str) -> Policy:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".docx":
        text, styles, headings = _read_docx(path)
    elif ext in (".txt", ".md"):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
        styles, headings = [], []
    elif ext == ".pdf":
        text = _read_pdf(path)
        styles, headings = [], []
    else:
        raise ValueError("不支持的格式：%s" % ext)

    p = Policy(path=path, name=os.path.splitext(os.path.basename(path))[0])
    p.full_text = text
    p.n_chars = len(_norm(text))
    p.has_heading_styles = styles
    p.paragraphs = [x.strip() for x in text.split("\n") if x.strip()]
    p.sections, p.headings = _split_sections(p.paragraphs, styles, headings)
    return p


def _read_docx(path: str):
    import docx
    d = docx.Document(path)
    parts, styles, headings = [], [], []
    for para in d.paragraphs:
        t = para.text.strip()
        st = para.style.name if para.style is not None else ""
        if not t:
            continue
        parts.append(t)
        if st.startswith("Heading") or st in ("标题 1", "标题 2", "标题 3"):
            styles.append(True)
            headings.append(t)
    for tbl in d.tables:
        for row in tbl.rows:
            cells = [c.text.strip() for c in row.cells if c.text.strip()]
            if cells:
                parts.append(" | ".join(cells))
    has_styles = bool(headings)
    return "\n".join(parts), has_styles, headings


def _read_pdf(path: str) -> str:
    try:
        import pypdf  # type: ignore
        r = pypdf.PdfReader(path)
        return "\n".join((pg.extract_text() or "") for pg in r.pages)
    except Exception:
        pass
    try:
        import fitz  # type: ignore
        doc = fitz.open(path)
        return "\n".join(pg.get_text() for pg in doc)
    except Exception:
        pass
    # 最后兜底：pdftotext
    import subprocess
    try:
        return subprocess.check_output(["pdftotext", "-layout", path, "-"], text=True)
    except Exception:
        raise RuntimeError("无法解析 PDF，请安装 pypdf 或将政策另存为 docx")


def _split_sections(paragraphs: List[str], has_styles: bool, style_headings: List[str]):
    """把段落折成小节。有标题样式的直接用；无样式的按编号形态识别。"""
    sections: List[Section] = []
    headings: List[str] = []
    cur_h = ""
    buf: List[str] = []
    for t in paragraphs:
        is_h = t in style_headings if has_styles else (
            len(t) <= 60 and _H_NUM.match(t) and not t.endswith("。"))
        # 长段也可能以 "三、" 开头但其实是正文，加长度与句号限制
        if is_h:
            if buf:
                sections.append(Section(cur_h, "\n".join(buf)))
                buf = []
            cur_h = t
            headings.append(t)
        else:
            buf.append(t)
    if buf:
        sections.append(Section(cur_h, "\n".join(buf)))
    if not sections and paragraphs:
        sections = [Section("", "\n".join(paragraphs))]
    return sections, headings
