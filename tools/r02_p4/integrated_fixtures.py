"""Fixed recipes for non-loadable metadata samples. Never invoke before ENV-SYN approval."""
from .bounds import Rejected
from .binary_fixtures import pe_header_model, _put

def table_stream():
    # Module, Assembly, AssemblyRef. No method bodies or code sections.
    b=bytearray(84)
    b[4:6]=b"\x02\x00"
    b[7]=1
    _put(b,8,(1<<0)|(1<<32)|(1<<35),8)
    for p in (24,28,32):
        _put(b,p,1,4)
    # Module row at 36, size 10.
    _put(b,38,1,2)
    # Assembly row at 46, size 22.
    _put(b,46,0x8004,4)
    _put(b,50,2,2)
    _put(b,64,16,2)
    # AssemblyRef row at 68, size 20; extend to 88.
    b.extend(bytes(4))
    _put(b,68,3,2)
    _put(b,82,32,2)
    return bytes(b)

def metadata():
    strings=b"\x00Synthetic.Unit\x00Sample.Assembly\x00Sample.Library\x00"
    tables=table_stream()
    b=bytearray(208)
    b[:4]=b"BSJB"
    _put(b,4,1,2)
    _put(b,6,1,2)
    _put(b,12,8,4)
    b[16:24]=b"v0.0\x00\x00\x00\x00"
    _put(b,26,2,2)
    _put(b,28,64,4)
    _put(b,32,len(tables),4)
    b[36:40]=b"#~\x00\x00"
    _put(b,40,152,4)
    _put(b,44,len(strings),4)
    b[48:60]=b"#Strings\x00\x00\x00\x00"
    b[64:64+len(tables)]=tables
    b[152:152+len(strings)]=strings
    return bytes(b)

def materialize(case_id):
    if case_id not in ("INT-001","INT-002","INT-003"):
        raise Rejected("UNKNOWN_INTEGRATED_FIXTURE")
    b=bytearray(pe_header_model())
    # Header-only file with synthetic metadata in an extended header region.
    # Intentionally not a loadable PE/CLR assembly.
    b.extend(bytes(512))
    _put(b,88+60,1024,4)
    _put(b,88+96+14*8,512,4)
    _put(b,88+96+14*8+4,72,4)
    _put(b,512,72,4)
    _put(b,516,2,2)
    _put(b,518,5,2)
    _put(b,520,640,4)
    _put(b,524,208,4)
    _put(b,528,1,4)
    b[640:848]=metadata()
    if case_id=="INT-002":
        _put(b,524,1024,4)
    if case_id=="INT-003":
        b[640:644]=b"BAD!"
    return bytes(b)
