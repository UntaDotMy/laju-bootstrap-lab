"""Static reference/model test ONLY, not a compiler or generated program run.

Construct a separately specified reference ELF in a non-executable sealed
memory file, decode it as data, and exercise the exact static rejection
and control-flow checks. No GitHub or other network interfaces.
Requires Linux memfd NOEXEC support and locally installed GNU as/objdump.
Pinned Ubuntu decoder and live capture custody are intentionally still
required in the real acceptance path; this test does not impersonate them.
"""
from pathlib import Path
import hashlib

def main():
    import hashlib
    root = Path(__file__).resolve().parents[1]
    def source(path,sha):
        b=(root/path).read_bytes()
        if hashlib.sha256(b).hexdigest()!=sha:
            raise ValueError("static reviewer input differs")
        return b.decode("utf-8")
    VERIFIER = source("ci/verify_p28_static.py", "d12ac40db79fa0a897449c4963cdb0acb232f49ffec827fe58ccefeaf0dddd7c")
    OLDREADER = source("ci/owned_held_coverage_reader.py", "1be1cf991ca25758e8c7ddb08955ba789368feb2c667bce393565975186d0f8d")
    import os,struct,subprocess,json,sys,hashlib,fcntl
    head=['.text','.Lbase:','.byte 0x7f,69,76,70,2,1,1','.zero 9','.short 2,62','.long 1','.quad 0x400000+.Lmain-.Lbase,64,0','.long 0','.short 64,56,1,0,0,0','.long 1,5','.quad 0,0x400000,0x400000,.Lend-.Lbase,.Lend-.Lbase,4096']
    leaf=['xor %eax,%eax','cmp $48,%dil','jb .Lret','cmp $57,%dil','setbe %al','.Lret: ret']
    read=['.Lmain: sub $16,%rsp','.Lretry: mov $0,%eax','mov $0,%edi','mov %rsp,%rsi','mov $1,%edx','syscall','cmp $-4,%rax','{disp32} je .Lretry','cmp $1,%rax','{disp32} jne .Lshort','movzbl (%rsp),%eax','{disp32} jmp .Lfinish','.Lshort: test %rax,%rax','mov $-2,%eax','{disp32} jne .Lfinish','mov $-1,%eax','.Lfinish: add $16,%rsp']
    rest=['cmp $48,%eax','{disp32} jne .Lfalse','mov $42,%eax','{disp32} jmp .Lend_if','.Lfalse: mov $7,%eax','.Lend_if: cmp $255,%eax','jbe .Lok','mov $60,%eax','mov $101,%edi','syscall','.Lok: mov %eax,%edi','mov $60,%eax','syscall','.Lend:']
    def fd():
     n=os.memfd_create('p28-nonexec-reference',0x08 | os.MFD_ALLOW_SEALING)
     os.fchmod(n,0o600)
     if os.fstat(n).st_mode & 0o111: raise SystemExit('reference fd executable')
     return n
    n=fd()
    subprocess.run(['/usr/bin/as','--64','-o',f'/proc/self/fd/{n}','-'],input=('\n'.join(head+leaf+read+rest)+'\n').encode(),pass_fds=(n,),check=True)
    data=os.pread(n,8192,0);h=struct.unpack_from('<Q',data,40)[0]; es,count,idx=struct.unpack_from('<HHH',data,58)
    sections=[struct.unpack_from('<IIQQQQIIQQ',data,h+q*es) for q in range(count)]
    ss=sections[idx];strings=data[ss[4]:ss[4]+ss[5]]; row=next(z for z in sections if strings[z[0]:].split(b'\0',1)[0]==b'.text')
    assert not any(z[1] in (4,9) and z[5] for z in sections)
    blob=data[row[4]:row[4]+row[5]]; assert len(blob)==264 and hashlib.sha256(blob).hexdigest()=='c2b0466e290c0a4862a3253224c6bc669f62e972951686ee9aeb99fa4f578079'
    g=fd();os.write(g,blob);fcntl.fcntl(g,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
    rr=subprocess.run(['/usr/bin/objdump','-D','-w','-z','-b','binary','-m','i386:x86-64','--start-address=120','--stop-address=264','--',f'/proc/self/fd/{g}'],stdout=subprocess.PIPE,check=True,pass_fds=(g,))

    # Test independent reference only, never compiler output. No app execution.
    from types import ModuleType
    import copy
    m = ModuleType("p28_static_review")
    exec(compile(VERIFIER, "verify_p28_static.py", "exec"),m.__dict__)
    rd = ModuleType("prior_held_reader");rd.__file__="/inert/ci/owned_held_coverage_reader.py"
    exec(compile(OLDREADER,rd.__file__,"exec"),rd.__dict__)
    rows0=rd._rows(rr.stdout,g,blob,120,264)
    rows=tuple((x.start,x.end,x.text) for x in rows0)
    def refuses(fn,*args):
        try: fn(*args)
        except (ValueError,RuntimeError): return
        raise AssertionError("negative control accepted")
    assert m._envelope(blob) is None
    assert m._check_rows(rows)==(36,30,6,1,2)
    bmut=0
    for i in range(len(blob)):
        a=bytearray(blob);a[i]^=1;refuses(m._envelope,bytes(a));bmut+=1
    refuses(m._envelope,blob[:-1]);refuses(m._envelope,blob+b"\x00")
    controls=0
    for i,(start,stop,txt) in enumerate(rows):
        for row in ((start,stop,"nop"),(start+1,stop,txt),(start,stop+1,txt)):
            refuses(m._check_rows,rows[:i]+(row,)+rows[i+1:]);controls+=1
    for off,label in ((0xa4,'je 0x88'),(0xd7,'jne 0x78'),(0x91,"mov $0x1,%edi"),(0x99,"mov $0x2,%edx"),(0x9e,"ret"),(0xb4,"movzbl 0x1(%rsp),%eax"),(0x101,"mov $0x1,%eax"),(0xff,"mov %edi,%eax"),(0xcb,"mov $0x0,%eax")):
        i=next(i for i,row in enumerate(rows) if row[0]==off);lo,hi,_=rows[i]
        refuses(m._check_rows,rows[:i]+((lo,hi,label),)+rows[i+1:]);controls+=1
    for v in (rows[:1],rows[:-1],rows[::-1],rows+(rows[-1],)):
        refuses(m._check_rows,v); controls+=1
    # A capability-free abstract reading, using the observed source-derived
    # instructions exclusively. Simulates a finite operating-system read
    # response (0, negative or 1), not a generated-machine-code execution.
    # Track relevant flags, read arguments and active frame for each path.
    def path(nr,datum,retry):
        M=(1<<64)-1;lo32=(1<<32)-1
        d={a:(end," ".join(op.split())) for a,end,op in rows}
        pc=136;sp=0;regs={};z=c=None;written=False;passed=0;reads=0
        while passed<128:
            passed+=1
            end,ins=d[pc];op,_,args=ins.partition(" ")
            u=args.split(",")
            if op=="sub":assert u==["$0x10","%rsp"] and sp==0;sp-=16
            elif op=="add":assert u==["$0x10","%rsp"] and sp==-16;sp+=16
            elif op=="mov":
                x,y=u
                regs[y]=int(x[1:],16) if x.startswith("$") else (sp if x=="%rsp" else regs[x])
            elif op=="cmp":
                x,r=u; width=M if r=="%rax" else lo32; x=int(x[1:],16)&width; r=regs[r]&width
                z,c=(r==x,r<x)
            elif op=="test":assert args=="%rax,%rax";z=(regs["%rax"]&M)==0;c=False
            elif op=="movzbl":assert args=="(%rsp),%eax" and written and sp==-16;regs["%eax"]=datum
            elif op=="syscall":
                if regs["%eax"]==60:
                    assert pc in (0xfd,0x106) and sp==0 and reads>0
                    return regs["%edi"],reads,passed
                assert pc==0x9e and regs["%eax"]==0 and regs["%edi"]==0
                assert regs["%rsi"]==sp==-16 and regs["%edx"]==1
                reads+=1;val=-4 if retry and reads==1 else nr
                regs["%rax"]=val&M; regs["%eax"]=val&lo32;written=(val==1)
            elif op in ("jmp","je","jne","jbe"):
                if op=="jmp" or (op=="je" and z) or (op=="jne" and not z) or (op=="jbe" and (c or z)):
                    end=int(args,16)
            else: raise AssertionError("reached a helper or unknown operation")
            pc=end
        raise AssertionError("unexpected finite-path timeout")
    for byte in range(256):
        for retry in (False,True):
            status,reads,_=path(1,byte,retry)
            assert (status,reads)==(42 if byte==48 else 7,1+int(retry))
    for syscall_result in (0,-1,-2,-5,-9,-11,-4095):
        for retry in (False,True):
            status,reads,_=path(syscall_result,0,retry);assert (status,reads)==(7,1+int(retry))
    print(json.dumps(dict(image_bytes=len(blob),text_rows=len(rows),reachable=30,
      helper_rows=6,app_runs=0,compiler_calls=0,reference_disassemblies=1,
      byte_mutations_refused=bmut,size_mutations_refused=2,row_controls_refused=controls,
      abstract_byte_paths=512,abstract_eof_or_error=14,read_fd=0,read_max_bytes=1,
      outcomes=[path(1,b,False)[0] for b in (48,47)],
      local_objdump=subprocess.check_output(['/usr/bin/objdump','--version']).decode().splitlines()[0])))

    os.close(g);os.close(n)


if __name__ == '__main__':
    main()
