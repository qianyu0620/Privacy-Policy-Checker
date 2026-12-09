import re

def safe_name(name):
    # Zip names may use either separator; reject absolute, traversal, NUL,
    # and drive-qualified paths before extraction.
    if not isinstance(name, str) or '\x00' in name:
        return False
    normal = name.replace('\\', '/')
    drive = bool(re.match(r'^[A-Za-z]:($|/)', normal))
    return not (normal.startswith('/') or drive or '..' in normal.split('/'))

def redact(value):
    if not isinstance(value,str): return value
    value=re.sub(r'(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*[^\s,;]+',r'\1=<redacted>',value)
    return value
