from pathlib import Path

def detect_format(path_or_bytes):
    if isinstance(path_or_bytes, (bytes, bytearray)):
        data = path_or_bytes[:20]
    else:
        with Path(path_or_bytes).open('rb') as fh:
            data = fh.read(20)
    if data[:4]==b'PK\x03\x04': return 'zip'
    if data[:4]==b'dex\n': return 'dex'
    if data[:6]==b'V1MMWX': return 'wxapkg'
    if (len(data) >= 14 and data[0] == 0xBE and data[13] == 0xED) or (len(data) >= 18 and data[4] == 0xBE and data[17] == 0xED):
        return 'wxapkg'
    return 'unknown'

def detect_path(path):
    s=str(path).lower()
    if s.endswith('.apk'): return 'apk'
    if s.endswith('.ipa'): return 'ipa'
    if s.endswith('.hap') or s.endswith('.hsp'): return 'hap'
    if s.endswith('.wxapkg') or s.endswith('.wxa'): return 'wxapkg'
    return detect_format(path)
