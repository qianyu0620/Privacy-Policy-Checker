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
    r"^\s*(?:[一二三四五六七八九十百]+[、.．]"
    r"|（[一二三四五六七八九十百]+）"
    r"|\([一二三四五六七八九十百]+\)"
    r"|第[一二三四五六七八九十百]+[章节条]"
    r"|\d{1,3}(?:\.\d{1,3}){1,3}\s*\S"
    r"|\d{1,3}[、.．]\s*\S"
    r"|[（(]\d{1,3}[)）]"
    r"|#{1,4}\s+\S"
    r"|【[^】]{2,30}】$)"
)
_TOC_LINE_RE = re.compile(r"^(?:目录|本(?:隐私)?政策将帮助您了解|内容提要|导览)\s*[：:]?")
_TOC_MULTI_NUM_RE = re.compile(r"(?:\d{1,2}[、.．]|[（(][一二三四五六七八九十]+[）)])")
_HAS_HTTP_URL_RE = re.compile(r"https?://", re.I)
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
    _section_spans: object = field(default=None, repr=False, compare=False)
    _norm_headings: object = field(default=None, repr=False, compare=False)
    _headings_set: object = field(default=None, repr=False, compare=False)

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

    def _get_section_spans(self):
        if self._section_spans is not None:
            return self._section_spans
        text = self.full_text
        spans = []
        search_pos = 0
        for sec in self.sections:
            body = sec.text.strip()
            hd = (sec.heading or "").strip()
            first_line = body.splitlines()[0].strip() if body else ""
            anchor = (hd + "\n" + first_line) if (hd and first_line) else (hd or first_line)
            sec_start = text.find(anchor, search_pos) if anchor else -1
            if sec_start < 0 and hd:
                sec_start = text.find(hd, search_pos)
            if sec_start < 0 and first_line:
                sec_start = text.find(first_line, search_pos)
            if sec_start >= 0:
                spans.append((sec_start, sec))
                step = max(len(anchor), len(body))
                search_pos = sec_start + max(1, step)
        self._section_spans = spans
        self._headings_set = set(self.headings)
        return spans

    @staticmethod
    def _is_toc_paragraph(paragraph: str) -> bool:
        p = (paragraph or "").strip()
        if not p or len(p) > 260:
            return False
        if _TOC_LINE_RE.match(p):
            return True
        if len(_TOC_MULTI_NUM_RE.findall(p)) >= 3 and p.count("；") + p.count(";") >= 2:
            return True
        return False

    def evidence(self, kws: List[str], max_items: int = 3,
                 max_chars: int = 1200, prefer_section: bool = True) -> List[str]:
        """Return complete paragraph/section evidence around keyword hits.

        Iterates beyond the first hit so Table-of-Contents / summary lines never
        shadow substantive clause bodies. Caches section spans for O(1) lookup.
        """
        text = self.full_text
        norm = self.norm_text
        spans = self._get_section_spans() if prefer_section else []
        headings_set = self._headings_set if self._headings_set is not None else set(self.headings)
        found = []
        toc_fallback = []
        for kw in kws:
            needle = _norm(kw)
            if not needle:
                continue
            search_from = 0
            picked = None
            for _occ in range(8):
                pos = norm.find(needle, search_from)
                if pos < 0:
                    break
                search_from = pos + len(needle)
                lo, hi = self._offsets[pos], self._offsets[pos + len(needle) - 1] + 1
                p_lo = text.rfind("\n", 0, lo) + 1
                p_hi = text.find("\n", hi)
                paragraph = text[p_lo:p_hi if p_hi >= 0 else None].strip()
                is_toc = self._is_toc_paragraph(paragraph)
                quote = paragraph
                if prefer_section and not is_toc:
                    matched_sec = None
                    for idx_s, (s_start, sec) in enumerate(spans):
                        s_end = spans[idx_s + 1][0] if idx_s + 1 < len(spans) else len(text)
                        if s_start <= p_lo < s_end:
                            matched_sec = sec
                            break
                    if matched_sec is not None:
                        body = matched_sec.text.strip()
                        if len(body) <= max_chars and matched_sec.heading in headings_set:
                            cand = body if body.startswith(matched_sec.heading) else matched_sec.heading + "\n" + body
                            if len(cand) <= max_chars and needle in _norm(cand):
                                quote = cand
                    else:
                        for sec in self.sections:
                            body = sec.text.strip()
                            if paragraph in body and len(body) <= max_chars and sec.heading in headings_set:
                                cand = body if body.startswith(sec.heading) else sec.heading + "\n" + body
                                if len(cand) <= max_chars and needle in _norm(cand):
                                    quote = cand
                                    break
                hard_cap = max(int(max_chars or 1200), 240)
                if quote and len(quote) > hard_cap:
                    hit_lo, hit_hi = lo, hi
                    win_budget = max(16, hard_cap - 2)
                    if len(paragraph) <= hard_cap:
                        quote = paragraph
                    else:
                        center = (hit_lo + hit_hi) // 2
                        w_lo = max(p_lo, center - win_budget // 2)
                        w_hi = min(p_hi if p_hi >= 0 else len(text), w_lo + win_budget)
                        if w_hi - w_lo < win_budget:
                            w_lo = max(p_lo, w_hi - win_budget)
                        if w_lo > p_lo:
                            p_end = max((text.rfind(sep, w_lo, min(hit_lo, w_lo + 120)) for sep in ("。", "；", "！", "？")), default=-1)
                            if p_end >= w_lo:
                                w_lo = p_end + 1
                        p_end_lim = p_hi if p_hi >= 0 else len(text)
                        if w_hi < p_end_lim:
                            s_end = max((text.rfind(sep, max(hit_hi, w_hi - 120), w_hi) for sep in ("。", "；", "！", "？")), default=-1)
                            if s_end >= hit_hi:
                                w_hi = s_end + 1
                        body_win = text[w_lo:w_hi].strip()
                        prefix = "…" if w_lo > p_lo else ""
                        suffix = "…" if w_hi < p_end_lim else ""
                        quote = (prefix + body_win + suffix)[:hard_cap]
                if is_toc:
                    if quote and quote not in toc_fallback:
                        toc_fallback.append(quote)
                    continue
                picked = quote
                break
            if picked and picked not in found:
                found.append(picked)
            if len(found) >= max_items:
                break
        if len(found) < max_items:
            for q in toc_fallback:
                if q not in found:
                    found.append(q)
                if len(found) >= max_items:
                    break
        return found

    def count(self, *kws: str) -> int:
        n = self.norm_text
        return sum(n.count(_norm(k)) for k in kws if k)

    def has_section_about(self, kws: List[str]) -> bool:
        norm_kws = [nk for nk in (_norm(k) for k in kws) if nk]
        if not norm_kws:
            return False
        if self._norm_headings is None:
            self._norm_headings = [_norm(h) for h in self.headings]
        for nh in self._norm_headings:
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
    if ch.isspace() or ch == "\u00ad" or unicodedata.category(ch) == "Cf":
        return ""
    s = unicodedata.normalize("NFKC", ch).casefold()
    return "".join(c for c in s if not c.isspace() and c != "\u00ad" and unicodedata.category(c) != "Cf")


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
    style_heading_idxs: Optional[set] = None
    if ext == ".docx":
        text, styles, headings, hyperlinks, style_heading_idxs = _read_docx_full(path)
    elif ext in (".txt", ".md"):
        with open(path, "rb") as f:
            text = _decode_text_bytes(f.read())
        styles, headings = False, []
    elif ext == ".pdf":
        text, hyperlinks = _read_pdf_with_links(path)
        styles, headings = False, []
    else:
        raise ValueError("不支持的格式：%s" % ext)

    text = re.sub(r"[\x0b\x0c]", "\n", text or "")
    text = re.sub(r"[\x00-\x08\x0e-\x1f\x7f]", "", text)
    p = Policy(path=path, name=os.path.splitext(os.path.basename(path))[0])
    p.full_text = text
    p.n_chars = len(_norm(text))
    p.has_heading_styles = bool(styles)
    p.hyperlinks = hyperlinks
    p.paragraphs = [x.strip() for x in text.split("\n") if x.strip()]
    p.sections, p.headings = _split_sections(
        p.paragraphs, bool(styles), headings, style_heading_idxs=style_heading_idxs
    )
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

    def _iter_active(node):
        del_tags = {"{%s}del" % _W_NS, "{%s}moveFrom" % _W_NS, "{%s}delText" % _W_NS}
        if node.tag in del_tags:
            return
        yield node
        for ch in node:
            yield from _iter_active(ch)

    active_nodes = list(_iter_active(elem))

    for hl in active_nodes:
        if hl.tag != hl_tag:
            continue
        rid = hl.get(rid_attr)
        if not rid or rid not in rels:
            continue
        rel = rels[rid]
        target = str(getattr(rel, "target_ref", "") or "").strip()
        anchor = "".join((t.text or "") for t in _iter_active(hl) if t.tag == t_tag).strip()
        _push(target, anchor)

    for fs in active_nodes:
        if fs.tag != fld_simple_tag:
            continue
        instr = fs.get(instr_attr) or ""
        m = _FIELD_HYPERLINK_RE.search(instr)
        if not m:
            continue
        anchor = "".join((t.text or "") for t in _iter_active(fs) if t.tag == t_tag).strip()
        _push(m.group(1), anchor)

    # Word 复杂域（<w:fldChar begin / separate / end>）常把 HYPERLINK URL 拆到多个 <w:r> 的 instrText 里
    saw_fld_char = False
    stack: List[Dict] = []
    for r_elem in active_nodes:
        if r_elem.tag != r_tag:
            continue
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
        for it in active_nodes:
            if it.tag != instr_text_tag:
                continue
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


_DOCX_SKIP_TAGS = frozenset({
    "{%s}del" % _W_NS,
    "{%s}moveFrom" % _W_NS,
    "{%s}pPr" % _W_NS,
    "{%s}rPr" % _W_NS,
    "{%s}instrText" % _W_NS,
    "{%s}delText" % _W_NS,
})
_DOCX_WRAPPER_TAGS = frozenset({
    "{%s}sdt" % _W_NS,
    "{%s}sdtContent" % _W_NS,
    "{%s}customXml" % _W_NS,
    "{%s}ins" % _W_NS,
    "{%s}moveTo" % _W_NS,
    "{%s}smartTag" % _W_NS,
})


def _clean_docx_text(s: str) -> str:
    s = re.sub(r"[\x0b\x0c]", "\n", s or "")
    return re.sub(r"[\x00-\x08\x0e-\x1f\x7f]", "", s)


def _extract_para_text(p_elem) -> str:
    """递归提取段落 XML 文本，覆盖修订插入(<w:ins>)、移动(<w:moveTo>)、
    内容控件(<w:sdt>)、超链接与简单/复杂域显示文本，跳过删除(<w:del>)与域指令。"""
    t_tag = "{%s}t" % _W_NS
    tab_tag = "{%s}tab" % _W_NS
    br_tag = "{%s}br" % _W_NS
    cr_tag = "{%s}cr" % _W_NS
    r_tag = "{%s}r" % _W_NS
    fc_tag = "{%s}fldChar" % _W_NS
    fc_type_attr = "{%s}fldCharType" % _W_NS
    parts: List[str] = []
    field_stack: List[str] = []

    def _walk(node) -> None:
        tag = node.tag
        if tag in _DOCX_SKIP_TAGS:
            return
        if tag == r_tag:
            fc = node.find(fc_tag)
            if fc is not None:
                ftype = (fc.get(fc_type_attr) or "").lower()
                if ftype == "begin":
                    field_stack.append("instr")
                    return
                if ftype == "separate":
                    if field_stack:
                        field_stack[-1] = "display"
                    return
                if ftype == "end":
                    if field_stack:
                        field_stack.pop()
                    return
            if field_stack and field_stack[-1] == "instr":
                return
        if tag == t_tag:
            if not (field_stack and field_stack[-1] == "instr") and node.text:
                parts.append(node.text)
            return
        if tag == tab_tag:
            if not (field_stack and field_stack[-1] == "instr"):
                parts.append("\t")
            return
        if tag in (br_tag, cr_tag):
            if not (field_stack and field_stack[-1] == "instr"):
                parts.append("\n")
            return
        for ch in node:
            _walk(ch)

    _walk(p_elem)
    return _clean_docx_text("".join(parts))


def _iter_block_elements(container):
    """按文档顺序展开 body/cell 内的 <w:p> 和 <w:tbl>，透传 <w:sdt>/<w:ins> 等包装节点。"""
    p_tag = "{%s}p" % _W_NS
    tbl_tag = "{%s}tbl" % _W_NS
    del_tag = "{%s}del" % _W_NS
    move_from_tag = "{%s}moveFrom" % _W_NS
    for child in container:
        tag = child.tag
        if tag in (del_tag, move_from_tag):
            continue
        if tag in (p_tag, tbl_tag):
            yield child
        elif tag in _DOCX_WRAPPER_TAGS:
            yield from _iter_block_elements(child)


def _is_heading_style(st_name: str) -> bool:
    s = (st_name or "").strip()
    if not s:
        return False
    low = s.lower()
    if "toc" in low or s.startswith("目录"):
        return False
    return (
        low.startswith("heading")
        or s.startswith("标题")
        or bool(re.match(r"^heading\s*\d", s, re.I))
    )


def _read_docx_full(path: str):
    import docx
    try:
        d = docx.Document(path)
    except Exception as exc:
        raise ValueError("无法解析 DOCX 文件：%s" % exc) from exc
    rels = getattr(d.part, "rels", {}) or {}
    style_map = {}
    try:
        for st in d.styles:
            sid = getattr(st, "style_id", None)
            if sid:
                style_map[sid] = str(getattr(st, "name", "") or "")
    except Exception:
        style_map = {}

    p_tag = "{%s}p" % _W_NS
    tbl_tag = "{%s}tbl" % _W_NS
    tr_tag = "{%s}tr" % _W_NS
    tc_tag = "{%s}tc" % _W_NS
    ppr_tag = "{%s}pPr" % _W_NS
    pstyle_tag = "{%s}pStyle" % _W_NS
    val_attr = "{%s}val" % _W_NS
    tcpr_tag = "{%s}tcPr" % _W_NS
    vmerge_tag = "{%s}vMerge" % _W_NS

    parts: List[str] = []
    headings: List[str] = []
    style_heading_idxs: set = set()
    hyperlinks: List[Dict] = []
    cur_heading = ""
    recent_paras: List[str] = []

    def _para_style_name(p_elem) -> str:
        ppr = p_elem.find(ppr_tag)
        if ppr is None:
            return ""
        ps = ppr.find(pstyle_tag)
        if ps is None:
            return ""
        sid = ps.get(val_attr) or ""
        return style_map.get(sid, sid)

    def _cell_is_vmerge_cont(tc_elem) -> bool:
        tcpr = tc_elem.find(tcpr_tag)
        if tcpr is None:
            return False
        vm = tcpr.find(vmerge_tag)
        if vm is None:
            return False
        v = (vm.get(val_attr) or "").lower()
        return v != "restart"

    def _cell_lines_and_subtables(tc_elem):
        c_lines: List[str] = []
        c_paras = []
        c_subtbls = []
        for blk in _iter_block_elements(tc_elem):
            if blk.tag == p_tag:
                c_paras.append(blk)
                pt = _extract_para_text(blk)
                for ln in pt.split("\n"):
                    ln_s = ln.strip()
                    if ln_s:
                        c_lines.append(ln_s)
            elif blk.tag == tbl_tag:
                c_subtbls.append(blk)
        return c_lines, c_paras, c_subtbls

    def _iter_tag_unwrapped(container, target_tag):
        del_tag = "{%s}del" % _W_NS
        move_from_tag = "{%s}moveFrom" % _W_NS
        for ch in container:
            if ch.tag in (del_tag, move_from_tag):
                continue
            if ch.tag == target_tag:
                yield ch
            elif ch.tag in _DOCX_WRAPPER_TAGS:
                yield from _iter_tag_unwrapped(ch, target_tag)

    def _walk_table(tbl_elem, heading_now: str) -> None:
        seen_tbl_tc = set()
        for tr_elem in _iter_tag_unwrapped(tbl_elem, tr_tag):
            seen_row_tc = set()
            unique_tcs = []
            for tc_elem in _iter_tag_unwrapped(tr_elem, tc_tag):
                # 直接存元素对象本身，防止 lxml 临时代理对象被 GC 回收后 id() 复用导致漏行/丢链接
                if tc_elem in seen_row_tc:
                    continue
                seen_row_tc.add(tc_elem)
                unique_tcs.append(tc_elem)
            cells: List[str] = []
            cell_payloads = []
            for tc_elem in unique_tcs:
                c_lines, c_paras, c_subtbls = _cell_lines_and_subtables(tc_elem)
                c_text = "；".join(c_lines).strip()
                if c_text and not _cell_is_vmerge_cont(tc_elem):
                    cells.append(c_text)
                cell_payloads.append((tc_elem, c_text, c_paras, c_subtbls))
            row_text = " | ".join(cells)
            if cells:
                parts.append(row_text)
            for tc_elem, _, c_paras, c_subtbls in cell_payloads:
                if tc_elem in seen_tbl_tc:
                    continue
                seen_tbl_tc.add(tc_elem)
                if cells:
                    for p_el in c_paras:
                        hyperlinks.extend(_extract_xml_hyperlinks(p_el, rels, row_text, heading_now))
                for sub_tbl in c_subtbls:
                    _walk_table(sub_tbl, heading_now)

    for child in _iter_block_elements(d.element.body):
        if child.tag == p_tag:
            raw_t = _extract_para_text(child)
            lines = [ln.strip() for ln in raw_t.split("\n") if ln.strip()]
            if not lines:
                continue
            st = _para_style_name(child)
            is_style_h = _is_heading_style(st)
            t_joined = " ".join(lines)
            is_num_h = (
                (not is_style_h)
                and len(lines) == 1
                and len(lines[0]) <= 60
                and bool(_H_NUM.match(lines[0]))
                and not lines[0].endswith("。")
                and not _HAS_HTTP_URL_RE.search(lines[0])
            )
            for ln in lines:
                idx = len(parts)
                parts.append(ln)
                if is_style_h:
                    style_heading_idxs.add(idx)
                    headings.append(ln)
            if is_style_h:
                cur_heading = t_joined
                recent_paras = []
            elif is_num_h:
                cur_heading = lines[0]
                recent_paras = []
            para_ctx = _para_window_context(recent_paras, t_joined)
            hyperlinks.extend(_extract_xml_hyperlinks(child, rels, para_ctx, cur_heading))
            if not is_style_h and not is_num_h:
                recent_paras.append(t_joined)
        elif child.tag == tbl_tag:
            _walk_table(child, cur_heading)
    has_styles = bool(headings)
    return "\n".join(parts), has_styles, headings, hyperlinks, style_heading_idxs


def _read_docx(path: str):
    text, has_styles, headings, hyperlinks, _ = _read_docx_full(path)
    return text, has_styles, headings, hyperlinks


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
        return subprocess.check_output(
            ["pdftotext", "-layout", "--", path, "-"], text=True, timeout=30
        ), []
    except Exception:
        raise RuntimeError("无法解析 PDF，请安装 pypdf 或将政策另存为 docx")


def _read_pdf(path: str) -> str:
    text, _ = _read_pdf_with_links(path)
    return text


def _split_sections(paragraphs: List[str], has_styles: bool, style_headings: List[str],
                    style_heading_idxs: Optional[set] = None):
    """把段落折成小节。有标题样式的优先按精确索引切分；标题样式过少（<3）时兼容编号形态识别。"""
    sections: List[Section] = []
    headings: List[str] = []
    use_num_fallback = (not has_styles) or (
        len(style_headings or ()) == 1 and not bool(_H_NUM.match(style_headings[0]))
    )
    cur_h = ""
    buf: List[str] = []
    for idx, t in enumerate(paragraphs):
        is_style_h = False
        if has_styles:
            is_style_h = (idx in style_heading_idxs) if style_heading_idxs is not None else (t in style_headings)
        is_h = is_style_h or (
            use_num_fallback
            and len(t) <= 60
            and bool(_H_NUM.match(t))
            and not t.endswith("。")
            and not _HAS_HTTP_URL_RE.search(t)
        )
        # 长段也可能以 "三、" 开头但其实是正文，加长度与句号限制
        if is_h:
            if buf:
                sections.append(Section(cur_h, "\n".join(buf)))
                buf = []
            elif cur_h:
                sections.append(Section(cur_h, ""))
            cur_h = t
            headings.append(t)
        else:
            buf.append(t)
    if buf:
        sections.append(Section(cur_h, "\n".join(buf)))
    elif cur_h:
        sections.append(Section(cur_h, ""))
    if not sections and paragraphs:
        sections = [Section("", "\n".join(paragraphs))]
    return sections, headings
