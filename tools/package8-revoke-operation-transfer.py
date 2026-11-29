"""Local-only create-new transfer preparation; never invokes its output."""
import ast,base64,hashlib
from pathlib import Path

REPO=Path(__file__).resolve().parents[1]
OUT=REPO/'output/package8-revoke-operation-diagnostic-569ed25'
SHA='7934830e60682f3b3ee4006d5a82e9fe6a215ca1ad1c9a641cbcad5b34b3fe5a'

def prepare():
    raw=(REPO/'tools/package8-revoke-operation-diagnostic.py').read_bytes()
    if (len(raw),hashlib.sha256(raw).hexdigest())!=(10065,SHA): raise ValueError('DIAGNOSTIC_PIN')
    tree=ast.parse(raw)
    helpers=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in {'require','directory','read'}]
    if len(helpers)!=3: raise ValueError('TRANSFER_HELPERS')
    source='import base64,hashlib,os,stat\nfrom pathlib import Path\nCAP=2097152\n'
    source+='\n\n'.join(ast.unparse(n) for n in helpers)+'\n'
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(n,ast.Name) and n.id in {'PARENT','CAPSULE','ROOT','OP_SHA'} for n in node.targets):
            source+=ast.unparse(node)+'\n'
    source+='ENCODED='+repr(base64.b64encode(raw).decode('ascii'))+'\n'
    source+='SHA='+repr(SHA)+'\n'
    source+='''try:
    os.umask(0o077)
    directory(PARENT); directory(CAPSULE)
    read(CAPSULE/'operation-024.json',OP_SHA)
    require(not os.path.lexists(ROOT))
    raw=base64.b64decode(ENCODED,validate=True)
    require(len(raw)==10065 and hashlib.sha256(raw).hexdigest()==SHA)
    compile(raw,'diagnostic.py','exec')
    ROOT.mkdir(mode=0o700); directory(ROOT)
    fd=os.open(ROOT/'diagnostic.py',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())
    read(ROOT/'diagnostic.py',SHA)
    require({p.name for p in ROOT.iterdir()}=={'diagnostic.py'})
    print('P8_REVOKE_DIAGNOSTIC_TRANSFER_PASS files=1 executed=False credentials=False')
except Exception:
    print('P8_REVOKE_DIAGNOSTIC_TRANSFER_STOP preserve=True retry=False'); raise SystemExit(1)
'''
    compile(source,'transfer.py','exec')
    OUT.mkdir(mode=0o700)
    with (OUT/'transfer.py').open('xb') as f: f.write(source.encode('utf-8'))
    print('LOCAL_DIAGNOSTIC_TRANSFER_PREPARED cloud=False')

if __name__=='__main__': prepare()
