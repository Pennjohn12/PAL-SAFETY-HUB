"""Local create-new revised-query transfer preparation; no cloud invocation."""
import ast,base64,hashlib
from pathlib import Path
REPO=Path(__file__).resolve().parents[1]
OUT=REPO/'output/package8-revoke-startup-query-56e9ce7'
SHA='ad1ac6cd3a137892d6525ed254d005aa4d913cc92ca6a2ba92be0383648c15bb'

def prepare():
    raw=(REPO/'tools/package8-revoke-startup-query.py').read_bytes()
    if (len(raw),hashlib.sha256(raw).hexdigest())!=(7889,SHA): raise ValueError('QUERY_PIN')
    tree=ast.parse(raw)
    helpers=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in {'require','checked'}]
    if len(helpers)!=2: raise ValueError('QUERY_TRANSFER_HELPERS')
    source='import base64,hashlib,os,stat\nfrom pathlib import Path\nCAP=2097152\n'
    source+='\n\n'.join(ast.unparse(n) for n in helpers)+'\n'
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(n,ast.Name) and n.id in
            {'PARENT','PREVIOUS','ROOT','STARTUP_PIN','INPUTS'} for n in node.targets): source+=ast.unparse(node)+'\n'
    source+='ENCODED='+repr(base64.b64encode(raw).decode('ascii'))+'\nSHA='+repr(SHA)+'\n'
    source+='''try:
    os.umask(0o077)
    for p in (PARENT,PREVIOUS):
        s=p.lstat(); require(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    checked(PREVIOUS/'diagnostic.py',STARTUP_PIN)
    for name,pin in INPUTS.items(): checked(PREVIOUS/name,pin)
    require(not os.path.lexists(ROOT))
    raw=base64.b64decode(ENCODED,validate=True)
    require(len(raw)==7889 and hashlib.sha256(raw).hexdigest()==SHA)
    compile(raw,'diagnostic.py','exec'); ROOT.mkdir(mode=0o700)
    s=ROOT.lstat(); require(ROOT.resolve(strict=True)==ROOT and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    fd=os.open(ROOT/'diagnostic.py',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        require(f.write(raw)==len(raw)); f.flush(); os.fsync(f.fileno())
    checked(ROOT/'diagnostic.py',SHA)
    require({p.name for p in ROOT.iterdir()}=={'diagnostic.py'})
    print('P8_REVOKE_REVISED_TRANSFER_PASS files=1 credentials=False executed=False')
except Exception:
    print('P8_REVOKE_REVISED_TRANSFER_STOP preserve=True retry=False'); raise SystemExit(1)
'''
    compile(source,'transfer.py','exec'); OUT.mkdir(mode=0o700)
    with (OUT/'transfer.py').open('xb') as f: f.write(source.encode('utf-8'))
    print('LOCAL_REVISED_QUERY_TRANSFER_PREPARED cloud=False')

if __name__=='__main__': prepare()
