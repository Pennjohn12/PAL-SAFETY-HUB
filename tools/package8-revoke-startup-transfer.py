"""Create-only local preparation, not a cloud execution entry point."""
import ast,base64,hashlib
from pathlib import Path
REPO=Path(__file__).resolve().parents[1]
OUT=REPO/'output/package8-revoke-startup-diagnostic-84aa826'
SHA='79c89bbec25e85b3ff5b455b4cc08a090e513d0a8e44b925c741df4997fa7428'

def prepare():
    raw=(REPO/'tools/package8-revoke-startup-diagnostic.py').read_bytes()
    if (len(raw),hashlib.sha256(raw).hexdigest())!=(15419,SHA): raise ValueError('STARTUP_PIN')
    tree=ast.parse(raw)
    helpers=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in {'require','directory','read'}]
    if len(helpers)!=3: raise ValueError('TRANSFER_HELPERS')
    source='import base64,hashlib,os,stat\nfrom pathlib import Path\nCAP=2097152\n'
    source+='\n\n'.join(ast.unparse(n) for n in helpers)+'\n'
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(n,ast.Name) and n.id in
            {'PARENT','CAPSULE','ROOT','PRIOR','PRIOR_SHA','OP_SHA','OBS_SHA'} for n in node.targets):
            source+=ast.unparse(node)+'\n'
    source+='ENCODED='+repr(base64.b64encode(raw).decode('ascii'))+'\nSHA='+repr(SHA)+'\n'
    source+='''try:
    os.umask(0o077)
    directory(PARENT); directory(CAPSULE); directory(PRIOR)
    read(CAPSULE/'operation-024.json',OP_SHA)
    read(PRIOR/'diagnostic.py',PRIOR_SHA)
    read(PRIOR/'observation.json',OBS_SHA)
    require(not os.path.lexists(ROOT))
    raw=base64.b64decode(ENCODED,validate=True)
    require(len(raw)==15419 and hashlib.sha256(raw).hexdigest()==SHA)
    compile(raw,'diagnostic.py','exec')
    ROOT.mkdir(mode=0o700); directory(ROOT)
    fd=os.open(ROOT/'diagnostic.py',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())
    read(ROOT/'diagnostic.py',SHA)
    require({p.name for p in ROOT.iterdir()}=={'diagnostic.py'})
    print('P8_REVOKE_STARTUP_TRANSFER_PASS files=1 executed=False credentials=False')
except Exception:
    print('P8_REVOKE_STARTUP_TRANSFER_STOP preserve=True retry=False'); raise SystemExit(1)
'''
    compile(source,'transfer.py','exec')
    OUT.mkdir(mode=0o700)
    with (OUT/'transfer.py').open('xb') as f: f.write(source.encode('utf-8'))
    print('LOCAL_STARTUP_TRANSFER_PREPARED cloud=False')

if __name__=='__main__': prepare()
