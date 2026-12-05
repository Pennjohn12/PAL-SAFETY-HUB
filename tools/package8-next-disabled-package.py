"""Local deterministic create-only packaging. Never executes its transfer."""
import ast
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys

REPO=Path(__file__).resolve().parents[1]
OUT=REPO/'output/package8-next-disabled-capsule-5e40012-v2'
REMOTE='/home/jvpanettiere/.pal-p8-corrected-update-8a06902/next-disabled-approve-5e40012-v2'
BASE='tools/package8-sdk14-first-update-run.py'
BASE_PIN=(16848,'bfc74a67839f00d3cd0e4b713b1921ae4aec6025d6559e246ad838ea89fb1334')
TEMPLATE='tools/package8-next-disabled-bootstrap-template.py'
TEMPLATE_PIN=(7429,'f8129aa21bc0bd2dafa728b220d6ed434a8ee895b121d7efc9cc63ee941b6106')
ADDITIONS={
 'tools/package8-next-disabled-flow.py':(5330,'9a2a04b21ef89fc809cd40dfd4d9153d24331491372d5dffe21d673bb8b455eb'),
 'tools/package8-next-disabled-integration.py':(9804,'4781dab9f49511d8162e45e3d5c93ff624db4ba5fb4e4c06180995dbd10dd380'),
 'tools/package8-next-disabled-postcheck.py':(8732,'357eb6210e428e8bc85bc7ea2da03d2a60d2200f2810fe91f3cb2bba3023561f'),
 'tools/package8-next-disabled-cloud-adapter.py':(13533,'b70ee1e5c46372181c3943fbbf3dd98b67b3472a435679a13aca191e58836f04'),
 'tools/package8-remaining-disabled-target-plan.py':(4684,'990987265da80d072112bf4c2e5fe7816ef03afda1a2619f3896ff0bf48aa87f'),
 'tools/package8-corrected-update-plan.py':(4656,'f27bdaf0358b857801379fed3df642cce85cf229e07236feddd1bf4b5131cc84'),
 'tools/package8-provider-metadata-verifier.py':(22409,'2fbab074c7854e897da6cea6cf1981221e6dc4d99560fa4a21cbe3ed0291c88d'),
 'tools/package8-native-provenance-readback.py':(6427,'9a2759db499159bce7941106c0c4ec91514867e65dc551ee34716ffa727d9bcc'),
 'output/package8-script-policy-3139c79/manifest.json':(3264,'8203b662c95af5513f6f2c6085730929367f47a75290e203ee3df3a0467660c1')}


def require(ok):
    if not ok: raise ValueError('NEXT_PACKAGE_CHECK_FAILED')


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')


def pin(raw): return len(raw),hashlib.sha256(raw).hexdigest()


def local(name,expected):
    path=REPO/name; require(path.resolve(strict=True)==path and not path.is_symlink())
    raw=path.read_bytes(); require(pin(raw)==expected); return raw


def dependencies():
    raw=local(BASE,BASE_PIN)
    nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.Assign)
           and any(isinstance(t,ast.Name) and t.id=='PINS' for t in n.targets)]
    require(len(nodes)==1)
    inherited=ast.literal_eval(nodes[0].value); del inherited['source.zip']
    return {**inherited,BASE:BASE_PIN,**ADDITIONS}


def decode(payload,expected):
    require(type(payload) is bytes and len(payload)<=262144 and type(expected) is dict and 1<=len(expected)<=40)
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream: raw=stream.read(1048577)
    require(len(raw)<=1048576)
    def pairs(items):
        require(len(items)==len(dict(items))); return dict(items)
    record=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False))
    require(type(record) is dict and set(record)==set(expected))
    contents={}
    for name,encoded in record.items():
        require(type(name) is str and name and '\\' not in name and ':' not in name
                and all(part not in ('','.','..') for part in name.split('/')) and not name.startswith('/'))
        require(type(encoded) is str)
        content=base64.b64decode(encoded,validate=True)
        require(base64.b64encode(content).decode('ascii')==encoded and pin(content)==tuple(expected[name]))
        contents[name]=content
    return contents


def bundle():
    pins=dependencies(); contents={name:local(name,p) for name,p in pins.items()}
    template=local(TEMPLATE,TEMPLATE_PIN).decode('utf-8')
    receipt=json.loads((REPO/'PAL_CONTROL/PACKAGE_8_MANAGED_SOURCE_BYTES_RESULT_2026_10_21.json').read_bytes())['record']
    receipt_raw=canonical(receipt)+b'\n'
    require(hashlib.sha256(canonical(receipt)).hexdigest()=='937a3f6fbf93f9e98c1b35d46d11daa5f0f70031e46e7d69ee27edb4f6d02ac2')
    manifest=canonical(pins)+b'\n'
    require(template.count('DEPENDENCIES_SHA_PLACEHOLDER')==1 and template.count('RECEIPT_PIN_PLACEHOLDER')==1)
    bootstrap=template.replace('DEPENDENCIES_SHA_PLACEHOLDER',hashlib.sha256(manifest).hexdigest())
    bootstrap=bootstrap.replace('RECEIPT_PIN_PLACEHOLDER',repr(pin(receipt_raw))).encode('utf-8')
    compile(bootstrap,'bootstrap.py','exec')
    contents.update({'dependencies.json':manifest,'bootstrap.py':bootstrap})
    expected={name:pin(raw) for name,raw in contents.items()}
    payload=gzip.compress(canonical({name:base64.b64encode(raw).decode('ascii') for name,raw in contents.items()}),compresslevel=9,mtime=0)
    require(decode(payload,expected)==contents)
    return contents,expected,payload,pin(receipt_raw)


def transfer(contents,expected,payload,receipt_pin):
    # Reuse the actual decoder and the actual private-file/closed-inventory
    # bootstrap helpers, not parallel weaker transfer implementations.
    tree=ast.parse(Path(__file__).read_bytes())
    helpers=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in {'require','pin','decode'}]
    boot=ast.parse(contents['bootstrap.py'])
    helpers.extend(n for n in boot.body if isinstance(n,ast.FunctionDef) and n.name in {'directory','checked','inventory','parse','canonical'})
    source='import base64,gzip,hashlib,io,json,os,re,stat\nfrom pathlib import Path\n'
    source+='\n\n'.join(ast.unparse(n) for n in helpers)+'\n'
    source+=f'ROOT=Path({REMOTE!r})\nPARENT=ROOT.parent\nEXPECTED={expected!r}\n'
    encoded=base64.b64encode(payload).decode('ascii')
    source+='ENCODED=(\n'+'\n'.join(repr(encoded[n:n+768]) for n in range(0,len(encoded),768))+'\n)\n'
    source+=f'COMPRESSED_SHA={hashlib.sha256(payload).hexdigest()!r}\nRECEIPT_PIN={receipt_pin!r}\n'
    source+='''try:
    os.umask(0o077)
    directory(PARENT)
    require(not os.path.lexists(ROOT))
    compressed=base64.b64decode(ENCODED,validate=True)
    require(hashlib.sha256(compressed).hexdigest()==COMPRESSED_SHA)
    values=decode(compressed,EXPECTED)
    checked(PARENT/'readonly-managed-source-bytes-6dcf5a2-source.zip',(154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6'))
    receipt=parse(checked(PARENT/'readonly-managed-source-bytes-6dcf5a2-result.json',RECEIPT_PIN))
    require(hashlib.sha256(canonical(receipt)).hexdigest()=='937a3f6fbf93f9e98c1b35d46d11daa5f0f70031e46e7d69ee27edb4f6d02ac2')
    for name,raw in values.items():
        if name.endswith('.py'): compile(raw,name,'exec')
    ROOT.mkdir(mode=0o700); directory(ROOT)
    dirs={parent for name in EXPECTED for parent in Path(name).parents if parent.as_posix()!='.'}
    for parent in sorted(dirs,key=lambda p:(len(p.parts),p.as_posix())):
        (ROOT/parent).mkdir(mode=0o700); directory(ROOT/parent)
    for name,raw in sorted(values.items()):
        fd=os.open(ROOT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            require(stream.write(raw)==len(raw)); stream.flush(); os.fsync(stream.fileno())
        checked(ROOT/name,EXPECTED[name])
    inventory(EXPECTED)
    print('P8_NEXT_TRANSFER_PASS files='+str(len(EXPECTED))+' credentials=False executed=False source_copy=False')
except Exception:
    print('P8_NEXT_TRANSFER_STOP preserve=True retry=False'); raise SystemExit(1)
'''
    compile(source,'next-transfer.py','exec'); return source.encode('utf-8')


def prepare(out=OUT):
    require(not out.exists()); contents,expected,payload,receipt_pin=bundle()
    generated=transfer(contents,expected,payload,receipt_pin)
    bootstrap_sha=expected['bootstrap.py'][1]
    verify_command=("python3 "+REMOTE+"/bootstrap.py --verify-capsule-only --bootstrap-sha256 "+bootstrap_sha+"\n").encode('ascii')
    record={'remote':REMOTE,'files':expected,'transferredFiles':len(expected),'sourceZipTransferred':False,
        'sourceZipExtracted':False,'decisionFileTransferred':False,'receiptPin':receipt_pin,
        'compressedPayload':pin(payload),'transfer':pin(generated),'bootstrap':expected['bootstrap.py'],
        'verificationCommand':pin(verify_command),'cloudExecuted':False,'buildAuthorized':False,
        'sourceReuseAuthorized':False,'releaseReady':False}
    out.mkdir(mode=0o700)
    for name,raw in {'dependencies.json':contents['dependencies.json'],'bootstrap.py':contents['bootstrap.py'],
        'capsule.gz':payload,'transfer.py':generated,'verify-command.txt':verify_command,
        'manifest.json':canonical(record)+b'\n'}.items():
        with (out/name).open('xb') as stream: stream.write(raw)
    print('P8_NEXT_LOCAL_PACKAGE_PASS files='+str(len(expected))+' cloud=False build=False')
    return record


if __name__=='__main__':
    require(sys.argv[1:]==['--prepare-local']); prepare()
