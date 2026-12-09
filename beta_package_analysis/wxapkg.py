import struct
from .limits import check_size

def parse_wxapkg(data):
    if hasattr(data,'read'): raw=data.read()
    else: raw=bytes(data)
    check_size(len(raw))
    result={'format':'wxapkg','size':len(raw),'files':[]}
    if len(raw)>=16 and raw[:4] in (b'\xbe\xb2\x00\x00',b'\x00\x00\xb2\xbe'):
      result['header']=raw[:16].hex()
    return result
