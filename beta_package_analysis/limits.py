MAX_FILE_SIZE=200*1024*1024
MAX_ENTRIES=10000
MAX_ENTRY_SIZE=50*1024*1024
MAX_TEXT=2*1024*1024

def check_size(size, limit=MAX_FILE_SIZE):
    if size<0 or size>limit: raise ValueError(f'file exceeds limit: {size}')

def check_entries(n):
    if n<0 or n>MAX_ENTRIES: raise ValueError('too many archive entries')

def check_entry_size(size):
    if size<0 or size>MAX_ENTRY_SIZE: raise ValueError('entry exceeds limit')
