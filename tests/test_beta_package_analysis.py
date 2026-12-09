import io,zipfile,tempfile
from beta_package_analysis.api import parse_artifact,analyze_bytes

def test_apk_zip():
 b=io.BytesIO();
 with zipfile.ZipFile(b,'w') as z:z.writestr('classes.dex',b'dex\n035\x00hello world')
 r=analyze_bytes(b.getvalue()); assert r['format']=='apk'; assert 'classes.dex' in r['entries']

def test_wx(): assert analyze_bytes(b'\xbe\xb2\x00\x00'+b'x'*20)['format']=='wxapkg'
