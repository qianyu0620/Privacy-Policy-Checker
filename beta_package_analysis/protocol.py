import json

def encode(result): return json.dumps(result,ensure_ascii=False,sort_keys=True)
def decode(line): return json.loads(line)
