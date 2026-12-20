#!/usr/bin/python3
"""OFFLINE, VERIFIER SIDE ONLY. Never install in/mount into the build or candidate runtime.
Only reads sealed, trusted-supervisor captures. Never executes an artifact. Local prototype, not a seed attestation.
python3 -I -B verify_stage0.py --self-test TRUSTED_LAB_CHECKOUT
python3 -I -B verify_stage0.py --bytes-only TRUSTED_LAB_CHECKOUT SEALED_PRE_EXECUTION_CAPTURE
python3 -I -B verify_stage0.py --check TRUSTED_LAB_CHECKOUT SEALED_SUPERVISOR_CAPTURE
"""
import argparse, contextlib, hashlib, json, os, re, stat, sys
from dataclasses import dataclass, replace
PIN = '6af1e779414de6a54149c7cb69110dce7666b388'
REF = {
    'stage0': ('upstream/stage0.laju','302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd', 50622),
    'exit42': ('upstream/exit42.laju','46da79b7d85c7b481854c4c58f3708ad2512fb89b7d6569d6fc4a10f780d10ad',33),
    'canary': ('upstream/return41.laju','5b4c4bda255997ded9c24ba33da62900112595dc6b1534a4eafb69aa7716c50a',33),
    'bad': ('upstream/missing-semicolon.laju','9e67f025476478ad8ed7054ed7e0ac9e480ec0ac99d81df7f30c9c40fd4b3d2f',None),
    'spec': ('upstream/vertical-slice.md','faa7968df9c2857728b7fbe55f79ed567db2b644f71c5f83f87e83d8e8acc771',None),
    'manifest': ('upstream/seed-manifest.md','8960deb92bf29071c6d0ed23460953ce611a9228ef23b2db84c6b4d3035c975e',None),
}
EXPECTED = 'de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179'
SENTINEL = b'Laju sandbox: preserve this existing output.\n'
CASES = ('exit42','return41','malformed-new','malformed-existing','valid-existing')
EXISTING = ('malformed-existing','valid-existing')
D = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDONLY
def sha(x): return hashlib.sha256(x).hexdigest()
class Refused(ValueError): pass
def check(x, msg):
    if not x: raise Refused(msg)
def references(repo):
    # Original raw MIT-licensed upstream blobs vendored unchanged from PIN.
    # Only the independent verifier sees the Markdown reference or its gold bytes.
    trusted=os.fspath(repo)
    r={}
    with directory(trusted) as base, directory('upstream',base) as fd:
        for name,(path,expected,size) in REF.items():
            b=read(fd,path.split('/')[-1],65536)
            check(sha(b)==expected and (size is None or len(b)==size), 'pin mismatch: '+path)
            r[name]=b
    fence=b'\x60'*3
    # Exactly one published hexadecimal reference block, independently pinned.
    blocks=re.findall(rb'(?m)^'+fence+rb'text\n([0-9a-f\n]+?)^'+fence+rb'$',r['spec'])
    blocks=[bytes.fromhex(b.decode('ascii')) for b in blocks]
    blocks=[b for b in blocks if len(b)==132]
    check(len(blocks)==1,'wrong 132-byte reference block count')
    golden=blocks[0]
    check(len(golden)==132 and sha(golden)==EXPECTED,'invalid verifier reference')
    r['golden']=golden
    # Stronger local oracle for this pin only: both inputs take the same literal branch.
    # Documented ELF entry offset 120, then 5-byte syscall-number load, then the 4-byte
    # status after its register-load opcode. No compiler-visible expected bytes.
    oi=126
    check(golden[oi-1:oi+4]==bytes([0xBF])+(42).to_bytes(4,'little'),'literal oracle structure changed')
    r['canary_image']=golden[:oi]+(41).to_bytes(4,'little')+golden[oi+4:]
    return r
@dataclass(frozen=True)
class Capture:
    source: bytes
    compiler_rc: int
    output: bytes | None
    runtime_rc: int | None = None
    stdout: bytes | None = None
    stderr: bytes | None = None
    before: bytes | None = None
    same_file: bool | None = None
    before_names: tuple = ()
    after_names: tuple = ()
def validate(c, ref, need_runtime=True):
    check(set(c)==set(CASES),'missing/extra case')
    for name in CASES:
        k=c[name]; pos=name in ('exit42','return41')
        sk='exit42' if name in ('exit42','valid-existing') else 'canary' if name=='return41' else 'bad'
        check(k.source==ref[sk],name+': wrong source actually submitted')
        check(k.before_names==(('program.elf',) if name in EXISTING else ()),name+': unexpected pre-run output directory')
        check(k.after_names==(() if name=='malformed-new' else ('program.elf',)),name+': missing file or unexpected write in output directory')
        if pos:
            check(k.compiler_rc==0 and isinstance(k.output,bytes) and bool(k.output),name+': compiler failed or no output')
            if need_runtime:
                check(k.runtime_rc==(42 if name=='exit42' else 41),name+': wrong runtime exit')
                check(k.stdout==k.stderr==b'',name+': runtime streams not empty')
            else:
                check(k.runtime_rc is None and k.stdout is None and k.stderr is None,name+': pre-execution captures must have no runtime records')
            check(k.before is None and k.same_file is None,name+': unexpected pre-existing target')
            if name=='exit42':
                check(len(k.output)==132 and sha(k.output)==EXPECTED and k.output==ref['golden'],'exit42: not identical to reference')
            else:
                check(k.output==ref['canary_image'] and k.output!=c['exit42'].output,'return41: incorrect literal output for this fixed Stage 0 source pin')
        else:
            want=73 if name=='valid-existing' else 65
            check(k.compiler_rc==want,name+': wrong rejection class; input/IO/internal trap/termination must remain distinct')
            check(k.runtime_rc is None and k.stdout is None and k.stderr is None,name+': must not execute an artifact')
            if name=='malformed-new':
                check(k.output is None and k.before is None and k.same_file is None,name+': created an artifact')
            else:
                check(k.before==SENTINEL and k.output==SENTINEL and k.same_file is True,name+': overwritten/replaced old output')
    return {'cases_checked':len(c),'input_bytes':len(c['exit42'].source),'output_bytes':len(c['exit42'].output),'exit42_sha256':sha(c['exit42'].output),'canary_sha256':sha(c['return41'].output)}
@contextlib.contextmanager
def directory(path, parent=None):
    fd=os.open(path,D,dir_fd=parent)
    try: yield fd
    finally: os.close(fd)
def read(fd, name, limit):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    with os.fdopen(f,'rb') as st:
        meta=os.fstat(st.fileno())
        check(stat.S_ISREG(meta.st_mode) and meta.st_size<=limit,name+': not regular/too large')
        b=st.read(limit+1)
        check(len(b)==meta.st_size and len(b)<=limit,name+': invalid read')
        return b
def rc(data):
    check(re.fullmatch(rb'(0|[1-9][0-9]{0,2})\n?',data) is not None,'bad exit record')
    n=int(data)
    check(n<=255,'invalid process exit')
    return n
def capture(root, need_runtime=True):
    out={}
    with directory(root) as base:
        check(set(os.listdir(base))==set(CASES),'unexpected capture directory entries')
        for name in CASES:
            files={'input.laju','compiler.rc','before-names.json','after-names.json'}
            if name in ('exit42','return41'):
                files|={'output.elf'}
                if need_runtime: files|={'runtime.rc','runtime.stdout','runtime.stderr'}
            if name in EXISTING: files|={'before.bin','output.elf','before-id.json','after-id.json'}
            with directory(name,base) as fd:
                check(set(os.listdir(fd))==files,name+': unexpected/missing capture file')
                src=read(fd,'input.laju',65536); code=rc(read(fd,'compiler.rc',5))
                elf=read(fd,'output.elf',65536) if 'output.elf' in files else None
                if 'runtime.rc' in files:
                    out[name]=Capture(src,code,elf,rc(read(fd,'runtime.rc',5)),read(fd,'runtime.stdout',4096),read(fd,'runtime.stderr',4096))
                elif 'before.bin' in files:
                    def ident(k):
                        obj=json.loads(read(fd,k,512))
                        check(type(obj) is list and len(obj)==6 and all(type(v) is int and v>=0 for v in obj), 'invalid [dev,ino,mode,size,mtime_ns,ctime_ns]')
                        check(stat.S_ISREG(obj[2]) and obj[3]==len(SENTINEL), 'bad sentinel metadata')
                        return obj
                    out[name]=Capture(src,code,elf,before=read(fd,'before.bin',4096),same_file=(ident('before-id.json')==ident('after-id.json')))
                else: out[name]=Capture(src,code,elf)
                def names(key):
                    a=json.loads(read(fd,key,1024))
                    check(type(a) is list and all(type(v) is str for v in a),'invalid supervisor output directory inventory')
                    return tuple(a)
                out[name]=replace(out[name],before_names=names('before-names.json'),after_names=names('after-names.json'))
    return out
def selftest(r):
    gold=r['golden']
    # Synthetic comparator inputs only, never executed or recorded as worker output.
    fake41=r['canary_image']  # comparison data only; not executed
    target=('program.elf',)
    ok={'exit42':Capture(r['exit42'],0,gold,42,b'',b'',after_names=target),
        'return41':Capture(r['canary'],0,fake41,41,b'',b'',after_names=target),
        'malformed-new':Capture(r['bad'],65,None),
        'malformed-existing':Capture(r['bad'],65,SENTINEL,before=SENTINEL,same_file=True,before_names=target,after_names=target),
        'valid-existing':Capture(r['exit42'],73,SENTINEL,before=SENTINEL,same_file=True,before_names=target,after_names=target)}
    validate(ok,r)
    edits=[
        ('exit42',{'source':r['canary']}),('exit42',{'output':gold[:-1]}),('exit42',{'output':gold+b'\0'}),('exit42',{'output':gold[:-1]+bytes([gold[-1]^1])}),('exit42',{'output':None}),('exit42',{'runtime_rc':0}),('exit42',{'stdout':b'x'}),('exit42',{'stderr':b'x'}),('exit42',{'compiler_rc':1}),
        ('return41',{'source':r['exit42']}),('return41',{'output':gold}),('return41',{'runtime_rc':42}),('return41',{'output':b'x'}),('return41',{'output':b'\x7fELFunrelated'}),('return41',{'stderr':b'!'}),
        ('malformed-new',{'source':b''}),('malformed-new',{'compiler_rc':70}),('malformed-new',{'compiler_rc':74}),('malformed-new',{'after_names':('.stage0-pending',)}),('malformed-new',{'compiler_rc':0}),('malformed-new',{'compiler_rc':255}),('malformed-new',{'output':b''}),('malformed-new',{'runtime_rc':42}),
        ('valid-existing',{'compiler_rc':74}),('valid-existing',{'output':gold}),('valid-existing',{'same_file':False}),('valid-existing',{'after_names':('program.elf','.stage0-pending')}),('malformed-existing',{'before':b''}),('malformed-existing',{'output':b''}),('malformed-existing',{'same_file':False}),
    ]
    for name,changes in edits:
        bad=ok|{name:replace(ok[name],**changes)}
        try: validate(bad,r)
        except Refused: continue
        raise Refused('missed synthetic refusal: '+name+' '+str(tuple(changes)))
    try: validate({k:v for k,v in ok.items() if k!='return41'},r)
    except Refused: pass
    else: raise Refused('missed missing-case refusal')
    pre={n:replace(v,runtime_rc=None,stdout=None,stderr=None) for n,v in ok.items()}
    validate(pre,r,False)
    for bad,mode in ((pre,True),(ok,False),(pre|{'return41':replace(pre['return41'],output=gold)},False)):
        try: validate(bad,r,mode)
        except Refused: continue
        raise Refused('missed pre-execution/final-stage refusal')
    return {'check':'verifier self-test ONLY','positive_synthetic_sets':2,'negative_synthetic_sets':len(edits)+4,'public_blobs_pinned':len(REF),'native_runs':0,'official_gate':'unpassed'}
def main():
    ap=argparse.ArgumentParser(); mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test',action='store_true'); mode.add_argument('--check',action='store_true'); mode.add_argument('--bytes-only',action='store_true')
    ap.add_argument('repo'); ap.add_argument('capture_path',nargs='?'); a=ap.parse_args()
    check((a.check or a.bytes_only)==bool(a.capture_path),'supply a sealed capture with --check/--bytes-only only')
    r=references(a.repo)
    if a.self_test: print(json.dumps(selftest(r),sort_keys=True))
    else:
        ans=validate(capture(a.capture_path,need_runtime=a.check),r,need_runtime=a.check)
        meaning=('pre-execution byte comparison and refusal checks ONLY, neither executable has been run' if a.bytes_only else 'final trusted-supervisor capture internally consistent only; origin, isolation and worker independence must be reviewed separately')
        print(json.dumps(dict(ans, check=meaning, official_gate='unpassed'),sort_keys=True))
if __name__=='__main__':
    try: main()
    except (OSError, ValueError) as exc: sys.exit('verification failed: '+str(exc))
