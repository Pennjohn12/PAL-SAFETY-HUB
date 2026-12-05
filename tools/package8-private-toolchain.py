"""Create one private pinned Node/pnpm toolchain; no cloud APIs or shared changes."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile

ROOT = Path('/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be')
NODE_PREFIX = 'node-v22.23.2-linux-x64/'
NODE_UPLOAD = Path('/home/jvpanettiere/pal-p8-node22-8855f09.tar.xz')
NODE_SIZE = 31058332
NODE_SHA = 'd60acfe00a2932254bb0ad20e01b0d74397a0875595de719654b214f4b03f307'
PNPM_UPLOAD = Path('/home/jvpanettiere/pal-p8-pnpm11-8855f09.tgz')
PNPM_SIZE = 8776044
PNPM_SHA = 'b9e49603540d04107b98e93917a30e6114970d403c23e40309a44ea9c2bca7fd'
NODE_FILES = {
    'bin/node': (124836408,'3517c2df0b2f8cd7f422b4b8450ef81c6889f08eb03e281d6de9079b15e6a327'),
    'LICENSE': (145485,'c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4'),
}
TREE_SHA = '2af96271e6049a508d39cb705926cced839812e5190d8f200c4a7e6133d26975'


def sha(body):
    return hashlib.sha256(body).hexdigest()


def manifest_bytes(records):
    return (json.dumps(records,sort_keys=True,separators=(',',':'))+'\n').encode()


def read_upload(path,size,digest):
    if path.resolve(strict=True)!=path:
        raise ValueError('upload path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or stat.S_IMODE(before.st_mode) not in (0o600,0o644) or before.st_size!=size:
            raise ValueError('upload metadata')
        with os.fdopen(fd,'rb',closefd=False) as stream:
            body=stream.read(size+1)
        after=os.fstat(fd)
        signature=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if signature(before)!=signature(after):
            raise ValueError('upload changed')
    finally:
        os.close(fd)
    if len(body)!=size or sha(body)!=digest:
        raise ValueError('integrity')
    return body


def members(archive,prefix,count):
    items=archive.getmembers()
    if len(items)!=count or len({m.name for m in items})!=count:
        raise ValueError('membership')
    for item in items:
        name=item.name
        if name==prefix.rstrip('/') and item.isdir():
            continue
        if not name.startswith(prefix):
            raise ValueError('prefix')
        relative=name[len(prefix):]
        if not relative or not re.fullmatch(r'[A-Za-z0-9_@.+/\-]+',relative) or any(p in ('','..','.') for p in relative.split('/')):
            raise ValueError('path')
        if not 0<=item.size<=150000000:
            raise ValueError('size')
    return items


def payloads(node_raw,pnpm_raw):
    if len(node_raw)!=NODE_SIZE or sha(node_raw)!=NODE_SHA or len(pnpm_raw)!=PNPM_SIZE or sha(pnpm_raw)!=PNPM_SHA:
        raise ValueError('integrity')
    values={}
    with tarfile.open(fileobj=io.BytesIO(node_raw),mode='r:xz') as archive:
        items=members(archive,NODE_PREFIX,5866)
        allowed_links={NODE_PREFIX+'bin/npm':'../lib/node_modules/npm/bin/npm-cli.js',NODE_PREFIX+'bin/npx':'../lib/node_modules/npm/bin/npx-cli.js',NODE_PREFIX+'bin/corepack':'../lib/node_modules/corepack/dist/corepack.js'}
        for item in items:
            # These three known vendor links are never extracted; npm/corepack are excluded.
            if item.issym() and allowed_links.get(item.name)==item.linkname:
                continue
            if not item.isfile() and not item.isdir():
                raise ValueError('node type')
        for name,(size,digest) in NODE_FILES.items():
            member=archive.getmember(NODE_PREFIX+name)
            if not member.isfile() or member.size!=size:
                raise ValueError('node member')
            body=archive.extractfile(member).read(size+1)
            if len(body)!=size or sha(body)!=digest:
                raise ValueError('node content')
            values['node/'+name]=body
    with tarfile.open(fileobj=io.BytesIO(pnpm_raw),mode='r:gz') as archive:
        items=members(archive,'package/',891)
        if any(not m.isfile() for m in items) or sum(m.size for m in items)!=36692471:
            raise ValueError('pnpm types')
        for item in items:
            body=archive.extractfile(item).read(item.size+1)
            if len(body)!=item.size:
                raise ValueError('pnpm size')
            values['pnpm/'+item.name[8:]]=body
    values['bin/pnpm']=(f'#!/usr/bin/bash\nexec "{ROOT.as_posix()}/tools/node/bin/node" "{ROOT.as_posix()}/tools/pnpm/bin/pnpm.mjs" "$@"\n').encode()
    records={name:{'size':len(body),'sha256':sha(body),'mode':0o700 if name in ('node/bin/node','bin/pnpm') else 0o600} for name,body in values.items()}
    if sha(manifest_bytes(records))!=TREE_SHA:
        raise ValueError('tree')
    return values,records


def write_new(path,body,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=mode or path.read_bytes()!=body:
        raise ValueError('write verify')


def verify_tree(root,records):
    observed=set()
    for directory,dirs,files in os.walk(root,followlinks=False):
        for name in dirs:
            p=Path(directory)/name;info=p.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
                raise ValueError('directory')
        for name in files:
            p=Path(directory)/name;relative=p.relative_to(root).as_posix();observed.add(relative)
            if relative not in records:
                raise ValueError('extra')
            expected=records[relative];info=p.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=expected['mode'] or info.st_size!=expected['size'] or sha(p.read_bytes())!=expected['sha256']:
                raise ValueError('file')
    if observed!=set(records):raise ValueError('missing')


def environment():
    return {'HOME':str(ROOT/'state/home'),'PATH':str(ROOT/'tools/bin')+':/usr/bin:/bin','LANG':'C.UTF-8','CI':'1','NO_UPDATE_NOTIFIER':'1','FIREBASE_CLI_DISABLE_UPDATE_CHECK':'true','XDG_CONFIG_HOME':str(ROOT/'state/config'),'XDG_CACHE_HOME':str(ROOT/'state/cache'),'TMPDIR':str(ROOT/'state/tmp')}


def main():
    stage='PRECHECK'
    try:
        os.umask(0o077)
        if len(sys.argv)!=1 or os.uname().sysname!='Linux' or os.uname().machine!='x86_64' or os.confstr('CS_GNU_LIBC_VERSION')!='glibc 2.39':
            raise ValueError('platform')
        if ROOT.parent.resolve(strict=True)!=ROOT.parent or ROOT.parent.stat().st_uid!=os.getuid() or os.path.lexists(ROOT):
            raise ValueError('root')
        stage='UPLOAD_VALIDATE'
        values,records=payloads(read_upload(NODE_UPLOAD,NODE_SIZE,NODE_SHA),read_upload(PNPM_UPLOAD,PNPM_SIZE,PNPM_SHA))
        stage='CREATE'
        ROOT.mkdir(mode=0o700)
        write_new(ROOT/'STARTED',b'P8_PRIVATE_TOOLCHAIN_STARTED\n')
        (ROOT/'tools').mkdir(mode=0o700)
        for name,body in sorted(values.items()):
            path=ROOT/'tools'/name
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            write_new(path,body,records[name]['mode'])
        write_new(ROOT/'manifest.json',manifest_bytes(records))
        for name in ('home','config','cache','tmp'):(ROOT/'state'/name).mkdir(mode=0o700,parents=True,exist_ok=True)
        stage='TREE_VERIFY'
        verify_tree(ROOT/'tools',records)
        stage='VERSIONS'
        node=str(ROOT/'tools/node/bin/node')
        for command,expected in [([node,'--version'],b'v22.23.2\n'),([node,str(ROOT/'tools/pnpm/bin/pnpm.mjs'),'--version'],b'11.19.0\n')]:
            with subprocess.Popen(['/usr/bin/timeout','--signal=TERM','--kill-after=5s','30s',*command],env=environment(),cwd=ROOT/'state',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as process:
                value=process.stdout.read(257)
                if len(value)>256:
                    process.terminate()
                    raise ValueError('output cap')
                if process.wait(timeout=36)!=0 or value!=expected:raise ValueError('version')
        verify_tree(ROOT/'tools',records)
        write_new(ROOT/'RESULT',b'P8_PRIVATE_TOOLCHAIN_PASS\n')
        print('P8_PRIVATE_TOOLCHAIN_PASS')
        print('P8_PRIVATE_TOOLCHAIN_TREE_SHA='+TREE_SHA)
        return 0
    except Exception:
        print('P8_PRIVATE_TOOLCHAIN_STOP|'+stage)
        return 1


if __name__=='__main__':sys.exit(main())
