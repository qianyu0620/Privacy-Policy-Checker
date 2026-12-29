import io
import warnings
import zipfile
from .limits import ZIP_ERRORS, check_entries, check_entry_size, read_zip_member
from .safety import safe_name
from .normalise import strings

def parse_apk(data):
    out={'format':'apk','entries':[],'manifest':None,'strings':[]}
    src = io.BytesIO(data) if isinstance(data, (bytes, bytearray)) else data
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(src) as z:
                infos=z.infolist(); check_entries(len(infos))
                for i in infos:
                    if not safe_name(i.filename): continue
                    check_entry_size(i.file_size); out['entries'].append(i.filename)
                    if i.filename=='AndroidManifest.xml': out['manifest_size']=i.file_size
                    if i.filename.endswith(('.dex','.so')) and i.file_size<5*1024*1024:
                        try:
                            out['strings'].extend(strings(read_zip_member(z, i, 5*1024*1024),6)[:1000])
                        except ZIP_ERRORS as exc:
                            if isinstance(exc, ValueError) and 'limit' in str(exc):
                                raise
                            continue
    except ZIP_ERRORS as exc:
        if isinstance(exc, ValueError) and ('limit' in str(exc) or 'too many' in str(exc)):
            raise
        out['error'] = 'not a valid zip: %s' % exc
    return out
