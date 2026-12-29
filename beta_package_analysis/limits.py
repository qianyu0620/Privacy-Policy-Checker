import lzma
import struct
import zipfile
import zlib

MAX_FILE_SIZE=600*1024*1024
MAX_ENTRIES=120000
MAX_ENTRY_SIZE=160*1024*1024
MAX_TEXT=2*1024*1024

ZIP_ERRORS = (
    zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, lzma.LZMAError,
    EOFError, RuntimeError, NotImplementedError, UnicodeDecodeError,
    ValueError, OSError, struct.error,
)

def check_size(size, limit=MAX_FILE_SIZE):
    if size<0 or size>limit: raise ValueError(f'file exceeds limit: {size}')

def check_entries(n):
    if n<0 or n>MAX_ENTRIES: raise ValueError('too many archive entries')

def check_entry_size(size):
    if size<0 or size>MAX_ENTRY_SIZE: raise ValueError('entry exceeds limit')

def read_zip_member(zf, member, max_bytes: int = MAX_ENTRY_SIZE) -> bytes:
    """Bounded zip member read defending against spoofed ZIP file_size headers."""
    limit = max(0, int(max_bytes))
    chunks = []
    total = 0
    with zf.open(member) as fh:
        while True:
            to_read = min(65536, (limit + 1) - total)
            if to_read <= 0:
                break
            chunk = fh.read(to_read)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError('entry exceeds limit')
    return b"".join(chunks)
