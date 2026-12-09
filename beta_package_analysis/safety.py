import re

def safe_name(name):
    return not (name.startswith('/') or '..' in name.replace('\\','/').split('/'))

def redact(value):
    if not isinstance(value,str): return value
    value=re.sub(r'(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*[^\s,;]+',r'\1=<redacted>',value)
    return value
