import sys, json, re, docx
from docx.table import Table
from docx.text.paragraph import Paragraph
from docx.oxml.ns import qn

def iter_blocks(doc):
    for child in doc.element.body.iterchildren():
        if child.tag==qn('w:p'): yield ('p', Paragraph(child,doc))
        elif child.tag==qn('w:tbl'): yield ('t', Table(child,doc))

path=sys.argv[1]
d=docx.Document(path)
blocks=list(iter_blocks(d))
items=[]; cur_sec=cur_group=None; in_detail=False
for i,(kind,blk) in enumerate(blocks):
    if kind!='p': continue
    st=blk.style.name if blk.style is not None else ''
    t=blk.text.strip()
    if st=='Heading 2' and t.startswith('五、'): in_detail=True; continue
    if not in_detail: continue
    if st=='Heading 3' and t.startswith('5.'): cur_sec=t
    elif st=='Heading 4' and t.startswith('5.'): cur_group=t
    elif st in ('Heading 5','Normal') and re.match(r'^5(?:\.\d+)+', t):
        m=re.match(r'^(5(?:\.\d+)+)\s*(.*)$', t)
        no, rest = m.group(1), m.group(2)
        m2=re.search(r'（(符合|不符合)）（(问题项|建议项)）\s*$', rest)
        if m2: concl, prio, title = m2.group(1), m2.group(2), rest[:m2.start()]
        else:
            concl=prio=None; title=rest
            m3=re.search(r'（(问题项|建议项)）\s*$', rest)
            if m3: prio=m3.group(1); title=rest[:m3.start()]
        tbl=None
        for j in range(i+1, min(i+4,len(blocks))):
            if blocks[j][0]=='t': tbl=blocks[j][1]; break
            if blocks[j][0]=='p' and blocks[j][1].text.strip(): break
        rows={}
        if tbl is not None:
            for r in tbl.rows:
                c=[x.text.strip() for x in r.cells]
                if len(c)>=2: rows[c[0]]=c[1]
        items.append(dict(no=no, title=title.strip(), section=cur_sec, group=cur_group,
            conclusion=concl, priority=prio, requirement=rows.get('要求',''),
            classification=rows.get('分类',''), standard=rows.get('标准规范',''),
            process=rows.get('测试过程',''), advice=rows.get('整改建议',''),
            imgs=sum(len(c._tc.findall('.//'+qn('w:drawing'))) for r in (tbl.rows if tbl else []) for c in r.cells)))
print(json.dumps(dict(file=path, items=items), ensure_ascii=False, indent=1))
