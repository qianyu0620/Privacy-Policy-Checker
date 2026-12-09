import re

def text(value):
    if isinstance(value,bytes): value=value.decode('utf-8','replace')
    return re.sub(r'\s+',' ',str(value)).strip()

def strings(blob, min_len=4):
    if not isinstance(blob,(bytes,bytearray)): blob=bytes(blob)
    out=[]
    for m in re.finditer(rb'[\x20-\x7e]{%d,}'%min_len,blob): out.append(m.group().decode('ascii','replace'))
    return out
