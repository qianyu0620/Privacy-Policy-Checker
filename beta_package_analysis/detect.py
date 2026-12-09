from pathlib import Path

def detect_format(path_or_bytes):
    data = path_or_bytes if isinstance(path_or_bytes,(bytes,bytearray)) else Path(path_or_bytes).read_bytes()[:8]
    if data[:4]==b'PK\x03\x04': return 'zip'
    if data[:4]==b'dex\n': return 'dex'
    return 'unknown'

def detect_path(path):
    s=str(path).lower()
    if s.endswith('.apk'): return 'apk'
    if s.endswith('.wxapkg') or s.endswith('.wxa'): return 'wxapkg'
    return detect_format(path)
