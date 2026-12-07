import sys, json, re, docx
from docx.document import Document as _Doc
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
cur_sec=None; cur_group=None; items=[]
for i,(kind,blk) in enumerate(blocks):
    if kind=='p':
        st=blk.style.name if blk.style is not None else ''
        t=blk.text.strip()
        if st=='Heading 3' and t.startswith('5.'):
            cur_sec=t
        elif st=='Heading 4' and t.startswith('5.'):
            cur_group=t
        elif st=='Heading 5':
            m=re.match(r'^(5(?:\.\d+)+)\s*(.*)$', t)
            if not m: continue
            no, rest = m.group(1), m.group(2)
            concl=None; prio=None
            m2=re.search(r'（(符合|不符合)）（(问题项|建议项)）\s*$', rest)
            if m2:
                concl=m2.group(1); prio=m2.group(2); title=rest[:m2.start()]
            else:
                m3=re.search(r'（(问题项|建议项)）\s*$', rest)
                if m3: prio=m3.group(1); title=rest[:m3.start()]
                else: title=rest
            # next table
            tbl=None
            for j in range(i+1, min(i+4,len(blocks))):
                if blocks[j][0]=='t': tbl=blocks[j][1]; break
                if blocks[j][0]=='p' and blocks[j][1].text.strip(): break
            rows={}
            if tbl is not None:
                for r in tbl.rows:
                    cells=[c.text.strip() for c in r.cells]
                    if len(cells)>=2: rows[cells[0]]=cells[1]
            items.append(dict(no=no, title=title.strip(), section=cur_sec, group=cur_group,
                requirement=rows.get('要求',''), classification=rows.get('分类',''),
                standard=rows.get('标准规范',''), tpl_process=rows.get('测试过程',''),
                tpl_advice=rows.get('整改建议',''), tpl_conclusion=concl, tpl_priority=prio))
print(json.dumps(items, ensure_ascii=False, indent=1))
