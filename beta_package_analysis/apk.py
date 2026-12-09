import zipfile
from .limits import check_entries,check_entry_size
from .safety import safe_name
from .normalise import strings

def parse_apk(data):
    out={'format':'apk','entries':[],'manifest':None,'strings':[]}
    with zipfile.ZipFile(data) as z:
      infos=z.infolist(); check_entries(len(infos))
      for i in infos:
        if not safe_name(i.filename): continue
        check_entry_size(i.file_size); out['entries'].append(i.filename)
        if i.filename=='AndroidManifest.xml': out['manifest_size']=i.file_size
        if i.filename.endswith(('.dex','.so')) and i.file_size<5*1024*1024:
          out['strings'].extend(strings(z.read(i),6)[:1000])
    return out
