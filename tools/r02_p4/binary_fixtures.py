"""Future materialization of fixed, non-executable synthetic metadata buffers.
No filesystem operations; never call before environmental verification.
"""
from .bounds import Rejected

def _put(buf,off,value,n):
    buf[off:off+n]=value.to_bytes(n,"little")

def pe_header_model(plus=False):
    # Header-only sample; no executable sections, no code or entry point.
    b=bytearray(512)
    b[:2]=b"MZ"
    _put(b,60,64,4)
    b[64:68]=b"PE\x00\x00"
    _put(b,68,34404 if plus else 332,2)
    base=112 if plus else 96
    optsize=base+16*8
    _put(b,84,optsize,2)
    opt=88
    _put(b,opt,523 if plus else 267,2)
    _put(b,opt+32,4096,4)
    _put(b,opt+36,512,4)
    _put(b,opt+56,4096,4)
    _put(b,opt+60,512,4)
    _put(b,opt+base-4,16,4)
    return bytes(b)

def metadata_root_model():
    # One descriptor and a synthetic strings heap. No method tables.
    b=bytearray(64)
    b[:4]=b"BSJB"
    _put(b,4,1,2)
    _put(b,6,1,2)
    _put(b,12,8,4)
    b[16:24]=b"v0.0\x00\x00\x00\x00"
    _put(b,26,1,2)
    _put(b,28,48,4)
    _put(b,32,16,4)
    b[36:45]=b"#Strings\x00"
    b[48:58]=b"\x00Example\x00\x00"
    return bytes(b)

def materialize(case_id):
    if case_id=="BIN-PE32-001":
        return pe_header_model()
    if case_id=="BIN-PE64-001":
        return pe_header_model(True)
    if case_id=="BIN-CLR-ROOT-001":
        return metadata_root_model()
    if case_id=="BIN-NEG-001":
        return b"MZ"
    raise Rejected("UNKNOWN_BINARY_FIXTURE")
