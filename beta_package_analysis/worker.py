import sys,json
from .api import parse_artifact
from .protocol import encode

def main():
 for line in sys.stdin:
  try:
   req=json.loads(line); path=req.get('path'); result=parse_artifact(path,req.get('options')); print(encode(result),flush=True)
  except Exception as e: print(encode({'error':str(e)}),flush=True)
if __name__=='__main__': main()
