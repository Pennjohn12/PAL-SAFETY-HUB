"""Local create-only capsule packaging. Does not execute generated transfer."""
import hashlib
from pathlib import Path
import sys
import types

ROOT=Path(__file__).resolve().parents[1]
RUNNER_SHA='132410364976c8749d13bcbb2eddab8fbea16c98a3abf14f706e09654faef118'


def prepare_module():
    path=ROOT/'tools/package8-sdk14-first-update-package.py'; raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != 'c63dbafa04b9eca51cf0ef240ed90bd762b31d637017ba3a9fa085f72b3eaebd':
        raise ValueError('PACKAGE_BASE_PIN')
    text=raw.decode('utf-8')
    for old,new in (("('tools', 'output', 'output/package8-sdk14-disabled-4cc931d')",
                    "('tools', 'output', 'output/package8-sdk14-disabled-4cc931d', 'output/package8-script-policy-3139c79')"),
                    ('require(len(expected) == 16)','require(len(expected) == 20)'),
                    ('require(len(decoded) == 15)','require(len(decoded) == 19)'),
                    ('files=16','files=20'),('transferred=15','transferred=19')):
        if text.count(old) != (2 if old=='files=16' else 1): raise ValueError('PACKAGE_SHAPE')
        text=text.replace(old,new)
    package=types.ModuleType('successor_package'); package.__file__=str(path)
    exec(compile(text,str(path),'exec'),package.__dict__)
    runner_path=ROOT/'tools/package8-corrected-update-run.py'; runner_raw=runner_path.read_bytes()
    if hashlib.sha256(runner_raw).hexdigest() != RUNNER_SHA: raise ValueError('RUNNER_PIN')
    runner=types.ModuleType('successor_runner'); runner.__file__=str(runner_path)
    exec(compile(runner_raw,str(runner_path),'exec'),runner.__dict__)
    adapter=runner.adapter()
    package.pins=lambda:{**adapter.PINS,runner.RUNNER:(len(runner_raw),RUNNER_SHA)}
    package.OUT=ROOT/'output/package8-corrected-update-8a06902-r02'
    package.REMOTE=runner.ROOT.as_posix()
    package.EXISTING_ZIP='/home/jvpanettiere/.pal-p8-script-policy-upload-3139c79/source.zip'
    return package


if __name__=='__main__':
    prepare_module().main()
