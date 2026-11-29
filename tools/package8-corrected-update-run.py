"""UNRUN: one corrected disabled Function update; specific build approval required."""
import hashlib
from pathlib import Path
import sys
import types

ROOT = Path('/home/jvpanettiere/.pal-p8-corrected-update-8a06902')
HERE = Path(__file__).resolve().parent
RUNNER = 'tools/package8-corrected-update-run.py'
ADDITIONS = {
    'tools/package8-sdk14-first-update-run.py': (16848,'bfc74a67839f00d3cd0e4b713b1921ae4aec6025d6559e246ad838ea89fb1334'),
    'tools/package8-corrected-update-plan.py': (4656,'f27bdaf0358b857801379fed3df642cce85cf229e07236feddd1bf4b5131cc84'),
    'tools/package8-corrected-update-integration.py': (3573,'f8f6fd00cd95bae18380260479b6695224d32c5696c92b3eabdb433c2d389a60'),
    'output/package8-script-policy-3139c79/manifest.json': (3264,'8203b662c95af5513f6f2c6085730929367f47a75290e203ee3df3a0467660c1'),
}


def definitions(path,pin):
    raw=path.read_bytes()
    if (len(raw),hashlib.sha256(raw).hexdigest()) != pin: raise ValueError('PIN')
    result=types.ModuleType(path.name); result.__file__=str(path)
    exec(compile(raw,str(path),'exec'),result.__dict__)
    return result


def adapter():
    base=definitions(HERE/'package8-sdk14-first-update-run.py',ADDITIONS['tools/package8-sdk14-first-update-run.py'])
    base.ROOT,base.RUNNER=ROOT,RUNNER
    base.PINS={**base.PINS,**ADDITIONS,'source.zip':(154004,'f34eb13ea6d224f0c774478a50c9c6d32a43d7f3b749d32e95d2e4b06be014c6')}
    base.DIRECTORIES=(*base.DIRECTORIES,'output/package8-script-policy-3139c79')
    original_load=base.load
    def load():
        _,upload,transport,payload=original_load()
        corrected=definitions(ROOT/'tools/package8-corrected-update-plan.py',ADDITIONS['tools/package8-corrected-update-plan.py'])
        integration=definitions(ROOT/'tools/package8-corrected-update-integration.py',ADDITIONS['tools/package8-corrected-update-integration.py'])
        return integration.configure(corrected),upload,transport,payload
    base.load=load
    return base


def main():
    try: base=adapter()
    except Exception:
        print('P8_CORRECTED_UPDATE_STOP|PIN'); return 1
    return base.main()


if __name__=='__main__': sys.exit(main())
