from pathlib import Path
from .detect import detect_path,detect_format
from .apk import parse_apk
from .wxapkg import parse_wxapkg

def analyze_bytes(data, name='artifact'):
    fmt=detect_format(data)
    if fmt=='zip':
      try: return parse_apk(__import__('io').BytesIO(data))
      except Exception as e: return {'format':'zip','error':str(e)}
    if data[:4] in (b'\xbe\xb2\x00\x00',b'\x00\x00\xb2\xbe'): return parse_wxapkg(data)
    return {'format':fmt,'size':len(data),'name':name}

def analyze_file(path, options=None):
    p=Path(path); data=p.read_bytes(); return analyze_bytes(data,p.name)

def parse_artifact(path, options=None):
    return analyze_file(path, options)
