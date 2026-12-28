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
    hyperlinks: List[Dict] = field(default_factory=list)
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
        text = self.full_text
        norm = self.norm_text
        found = []
        for kw in kws:
            needle = _norm(kw)
            if not needle: continue
            pos = norm.find(needle)
            if pos < 0: continue  # Never present an unverified model phrase as a quote.
            lo, hi = self._offsets[pos], self._offsets[pos + len(needle) - 1] + 1
            lo = text.rfind("\n", 0, lo) + 1
            hi = text.find("\n", hi)
            paragraph = text[lo:hi if hi >= 0 else None].strip()
            quote = paragraph
            if prefer_section:
                matched_sec = None
                search_pos = 0
                spans = []
                for sec in self.sections:
                    body = sec.text.strip()
                    anchor = (sec.heading or "").strip() or (body.splitlines()[0].strip() if body else "")
                    sec_start = text.find(anchor, search_pos) if anchor else -1
                    if sec_start >= 0:
                        spans.append((sec_start, sec))
                        search_pos = sec_start + len(anchor)
                for idx_s, (s_start, sec) in enumerate(spans):
                    s_end = spans[idx_s + 1][0] if idx_s + 1 < len(spans) else len(text)
                    if s_start <= lo < s_end:
                        matched_sec = sec
                        break
                if matched_sec is not None:
                    body = matched_sec.text.strip()
                    if len(body) <= max_chars and matched_sec.heading in self.headings:
                        quote = body if body.startswith(matched_sec.heading) else matched_sec.heading + "\n" + body
                else:
                    for sec in self.sections:
                        body = sec.text.strip()
                        if paragraph in body and len(body) <= max_chars and sec.heading in self.headings:
                            quote = body if body.startswith(sec.heading) else sec.heading + "\n" + body
                            break
            if quote and quote not in found: found.append(quote)
            if len(found) >= max_items: break
        return found

    def count(self, *kws: str) -> int:
        n = self.norm_text
        return sum(n.count(_norm(k)) for k in kws if k)

    def has_section_about(self, kws: List[str]) -> bool:
        norm_kws = [nk for nk in (_norm(k) for k in kws) if nk]
        if not norm_kws:
            return False
        for h in self.headings:
            nh = _norm(h)
            if any(nk in nh for nk in norm_kws):
                return True
        return False

    def summary(self) -> Dict:
        return dict(name=self.name, chars=self.n_chars, n_chars=self.n_chars,
                    sections=len(self.sections), headings=len(self.headings),
                    paragraphs=len(self.paragraphs),
                    has_heading_styles=self.has_heading_styles,
                    hyperlinks=len(self.hyperlinks))


def _fold(ch: str) -> str:
    if ch.isspace() or ch in "\u200b\ufeff\u00ad":
        return ""
    return unicodedata.normalize("NFKC", ch).casefold() if ord(ch) < 128 or ord(ch) >= 0xff00 else ch


def _norm(s: str) -> str:
    return "".join(_fold(ch) for ch in (s or ""))


# ---------------------------------------------------------------------------
# 读取各种格式
# ---------------------------------------------------------------------------

def _decode_text_bytes(raw: bytes) -> str:
    """兼容 UTF-8 / UTF-8-BOM / UTF-16-BOM / GB18030(GBK) 的纯文本解码。"""
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("gb18030")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")


def load_policy(path: str) -> Policy:
    ext = os.path.splitext(path)[1].lower()
    hyperlinks: List[Dict] = []
    if ext == ".docx":
        text, styles, headings, hyperlinks = _read_docx(path)
    elif ext in (".txt", ".md"):
        with open(path, "rb") as f:
            text = _decode_text_bytes(f.read())
        styles, headings = [], []
    elif ext == ".pdf":
        text, hyperlinks = _read_pdf_with_links(path)
        styles, headings = [], []
    else:
        raise ValueError("不支持的格式：%s" % ext)

    text = re.sub(r"[\x0b\x0c]", "\n", text or "")
    text = re.sub(r"[\x00-\x08\x0e-\x1f\x7f]", "", text)
    p = Policy(path=path, name=os.path.splitext(os.path.basename(path))[0])
    p.full_text = text
    p.n_chars = len(_norm(text))
    p.has_heading_styles = styles
    p.hyperlinks = hyperlinks
    p.paragraphs = [x.strip() for x in text.split("\n") if x.strip()]
    p.sections, p.headings = _split_sections(p.paragraphs, styles, headings)
    return p


_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_FIELD_HYPERLINK_RE = re.compile(r'HYPERLINK\s+"(https?://[^"]+)"', re.I)
_ITEM_HEADER_RE = re.compile(r"^\s*(?:[(（]?\d{1,3}[)）.、]|•|·|-|\*)\s*\S")
_SDK_NAME_KV_RE = re.compile(
    r"^\s*(?:SDK\s*名称|第三方\s*(?:SDK\s*)?名称|插件名称|组件名称|合作方名称|名称)\s*[：:]\s*\S",
    re.I,
)


def _extract_xml_hyperlinks(elem, rels, context: str, heading: str) -> List[Dict]:
    """从 docx 段落 XML 元素中提取 <w:hyperlink>、fldSimple 与跨 <w:r> 拆分的域代码超链接。"""
    out: List[Dict] = []
    seen = set()
    hl_tag = "{%s}hyperlink" % _W_NS
    rid_attr = "{%s}id" % _R_NS
    t_tag = "{%s}t" % _W_NS
    r_tag = "{%s}r" % _W_NS
    fld_simple_tag = "{%s}fldSimple" % _W_NS
    fld_char_tag = "{%s}fldChar" % _W_NS
    fld_char_type_attr = "{%s}fldCharType" % _W_NS
    instr_attr = "{%s}instr" % _W_NS
    instr_text_tag = "{%s}instrText" % _W_NS
    ctx_clean = (context or "").strip()[:360]
    hd_clean = (heading or "").strip()[:100]

    def _push(url: str, anchor: str) -> None:
        u = (url or "").strip()
        if not u or not re.match(r"^https?://", u, re.I):
            return
        a = (anchor or "").strip()[:120]
        key = (u, a)
        if key in seen:
            return
        seen.add(key)
        out.append({
            "url": u,
            "text": a,
            "context": ctx_clean,
            "heading": hd_clean,
            "source": "docx-hyperlink",
        })

    for hl in elem.iter(hl_tag):
        rid = hl.get(rid_attr)
        if not rid or rid not in rels:
            continue
        rel = rels[rid]
        target = str(getattr(rel, "target_ref", "") or "").strip()
        anchor = "".join((t.text or "") for t in hl.iter(t_tag)).strip()
        _push(target, anchor)

    for fs in elem.iter(fld_simple_tag):
        instr = fs.get(instr_attr) or ""
        m = _FIELD_HYPERLINK_RE.search(instr)
        if not m:
            continue
        anchor = "".join((t.text or "") for t in fs.iter(t_tag)).strip()
        _push(m.group(1), anchor)

    # Word 复杂域（<w:fldChar begin / separate / end>）常把 HYPERLINK URL 拆到多个 <w:r> 的 instrText 里
    saw_fld_char = False
    stack: List[Dict] = []
    for r_elem in elem.iter(r_tag):
        fc = r_elem.find(fld_char_tag)
        if fc is not None:
            saw_fld_char = True
            ftype = (fc.get(fld_char_type_attr) or "").lower()
            if ftype == "begin":
                stack.append({"mode": "instr", "instr": [], "text": []})
                continue
            if ftype == "separate":
                if stack:
                    stack[-1]["mode"] = "display"
                continue
            if ftype == "end":
                if stack:
                    frame = stack.pop()
                    instr_full = "".join(frame["instr"])
                    anchor_full = "".join(frame["text"]).strip()
                    for m in _FIELD_HYPERLINK_RE.finditer(instr_full):
                        _push(m.group(1), anchor_full)
                continue
        if not stack:
            continue
        frame = stack[-1]
        if frame["mode"] == "instr":
            for it in r_elem.findall(instr_text_tag):
                if it.text:
                    frame["instr"].append(it.text)
        elif frame["mode"] == "display":
            for tn in r_elem.findall(t_tag):
                if tn.text:
                    frame["text"].append(tn.text)
    while stack:
        frame = stack.pop()
        instr_full = "".join(frame["instr"])
        anchor_full = "".join(frame["text"]).strip()
        for m in _FIELD_HYPERLINK_RE.finditer(instr_full):
            _push(m.group(1), anchor_full)

    if not saw_fld_char:
        for it in elem.iter(instr_text_tag):
            instr = it.text or ""
            for m in _FIELD_HYPERLINK_RE.finditer(instr):
                _push(m.group(1), "")

    return out


def _para_window_context(recent_paras: List[str], cur_text: str) -> str:
    """为段落超链接拼装最多回溯 4 行的块级上下文（遇编号项标题或 SDK名称 行即停）。"""
    if not recent_paras:
        return cur_text
    collected = [cur_text]
    for prev in reversed(recent_paras[-4:]):
        collected.insert(0, prev)
        if _ITEM_HEADER_RE.match(prev) or _SDK_NAME_KV_RE.match(prev):
            break
    return " | ".join(collected)[:360]


def _read_docx(path: str):
    import docx
    d = docx.Document(path)
    rels = getattr(d.part, "rels", {}) or {}
    parts, styles, headings, hyperlinks = [], [], [], []
    para_map = {p._element: p for p in d.paragraphs}
    tbl_map = {t._element: t for t in d.tables}
    cur_heading = ""
    recent_paras: List[str] = []

    def _walk_table(tbl, heading_now: str) -> None:
        seen_tbl_tc = set()
        for row in tbl.rows:
            seen_row_tc = set()
            unique_cells = []
            for cell in row.cells:
                tc_id = id(cell._tc)
                if tc_id in seen_row_tc:
                    continue
                seen_row_tc.add(tc_id)
                unique_cells.append(cell)
            cells = [c.text.strip() for c in unique_cells if c.text.strip()]
            row_text = " | ".join(cells)
            if cells:
                parts.append(row_text)
            for cell in unique_cells:
                tc_id = id(cell._tc)
                if tc_id in seen_tbl_tc:
                    continue
                seen_tbl_tc.add(tc_id)
                if cells:
                    for para in cell.paragraphs:
                        hyperlinks.extend(_extract_xml_hyperlinks(para._element, rels, row_text, heading_now))
                for sub_tbl in cell.tables:
                    _walk_table(sub_tbl, heading_now)

    for child in d.element.body:
        if child in para_map:
            para = para_map[child]
            t = para.text.strip()
            st = para.style.name if para.style is not None else ""
            if not t:
                continue
            parts.append(t)
            is_style_h = st.startswith("Heading") or st in ("标题 1", "标题 2", "标题 3")
            is_num_h = len(t) <= 60 and bool(_H_NUM.match(t)) and not t.endswith("。")
            if is_style_h:
                styles.append(True)
                headings.append(t)
                cur_heading = t
                recent_paras = []
            elif is_num_h:
                cur_heading = t
                recent_paras = []
            para_ctx = _para_window_context(recent_paras, t)
            hyperlinks.extend(_extract_xml_hyperlinks(para._element, rels, para_ctx, cur_heading))
            if not is_style_h and not is_num_h:
                recent_paras.append(t)
        elif child in tbl_map:
            _walk_table(tbl_map[child], cur_heading)
    has_styles = bool(headings)
    return "\n".join(parts), has_styles, headings, hyperlinks


def _read_pdf_with_links(path: str):
    hyperlinks: List[Dict] = []
    try:
        import pypdf  # type: ignore
        r = pypdf.PdfReader(path)
        page_texts = []
        for idx, pg in enumerate(r.pages, 1):
            pg_text = pg.extract_text() or ""
            page_texts.append(pg_text)
            try:
                annots = pg.get("/Annots") or []
                if hasattr(annots, "get_object"):
                    annots = annots.get_object()
                for ref in (annots or []):
                    obj = ref.get_object() if hasattr(ref, "get_object") else ref
                    if not isinstance(obj, dict):
                        continue
                    action = obj.get("/A")
                    action = action.get_object() if hasattr(action, "get_object") else action
                    uri = action.get("/URI") if isinstance(action, dict) else None
                    uri_str = str(uri or "").strip()
                    if uri_str and re.match(r"^https?://", uri_str, re.I):
                        hyperlinks.append({
                            "url": uri_str,
                            "text": "",
                            "context": re.sub(r"\s+", " ", pg_text).strip()[:200],
                            "heading": "第%d页" % idx,
                            "source": "pdf-annot",
                        })
            except Exception:
                pass
        return "\n".join(page_texts), hyperlinks
    except Exception:
        pass
    try:
        import fitz  # type: ignore
        doc = fitz.open(path)
        return "\n".join(pg.get_text() for pg in doc), []
    except Exception:
        pass
    # 最后兜底：pdftotext
    import subprocess
    try:
        return subprocess.check_output(["pdftotext", "-layout", path, "-"], text=True), []
    except Exception:
        raise RuntimeError("无法解析 PDF，请安装 pypdf 或将政策另存为 docx")


def _read_pdf(path: str) -> str:
    text, _ = _read_pdf_with_links(path)
    return text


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
